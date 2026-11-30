#!/usr/bin/env node
/**
 * Item #32 Path B End-to-End Browser E2EE & Wire-Capture Verification Suite
 *
 * Exercises:
 *   1. WebCrypto helper parity (`extension/scripts/crypto.js` & `app/index.html` inline `Au1Crypto`):
 *      - `decryptVaultEnvelope` iteration fallback [parsed.iterations, 250000, 600000] + AAD fallback
 *      - `canonicalJsonStringify` exact parity with Python `json.dumps(..., sort_keys=True, separators=(",", ":"))`
 *      - `verifyLegacyExportBundle` schema & SHA-256 verification + plaintext/tamper rejection
 *      - `normalizeMigratedVault` for Web/Python and Rust `otter-cli` `payload: {kind, data}` items + prototype-pollution strip
 *   2. Real Chromium CDP <-> Fault-Injectable Wire-Capture Proxy <-> Real `app/server.py`:
 *      - Anti-enumeration login failure parity (unknown vs legacy account) + `#authLegacyHintRow`
 *      - Deep-link `/?action=migrate-legacy` opening `#authLegacyMigrateContainer`
 *      - SHA-256 tamper rejection BEFORE password prompt + >15 MiB client-side file size guard
 *      - 100% offline Step 1 decryption (ZERO network requests) + item count + amber 2FA notice
 *      - Step 2 `409` username conflict preserving decrypted vault in RAM -> fresh ZK registration + P-256 recovery key
 *      - Injected `500` on first `PUT /api/vault/blob` -> idempotent "Retry Encrypted Upload" -> `200` (single registration)
 *      - Post-migration unlocked Web UI sentinel check + Thai clipboard sensitivity check + Extension `background.js` unlock
 *   3. Post-auth `#importModal` `"au1password-encrypted"` local WebCrypto decrypt & `PUT /api/vault/blob` persist (never `/api/vault/import`)
 *   4. Zero-Knowledge Wire Capture & Server Log Invariant: zero secrets in any captured HTTP traffic or server logs.
 */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const Au1Crypto = require(path.join(repoRoot, "extension/scripts/crypto.js"));

let passed = 0;
let failed = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  \x1b[32m✔ PASS\x1b[0m: ${name}`);
  } catch (err) {
    failed += 1;
    failures.push({ name, err });
    console.log(`  \x1b[31m✖ FAIL\x1b[0m: ${name}`);
    console.log(`    \x1b[33mError\x1b[0m: ${err.stack || err.message}`);
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

async function startBackendServer(dataDir, extraEnv = {}) {
  const port = await getFreePort();
  const env = {
    ...process.env,
    AU1_DATA_DIR: dataDir,
    PORT: String(port),
    ...extraEnv
  };
  const proc = spawn("python3", [path.join(repoRoot, "app/server.py"), "--headless"], {
    env,
    stdio: ["ignore", "pipe", "pipe"]
  });
  let logsBuf = "";
  proc.stdout.on("data", chunk => { logsBuf += chunk.toString(); });
  proc.stderr.on("data", chunk => { logsBuf += chunk.toString(); });
  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${baseUrl}/api/vault/status`);
      if (res.status === 200) {
        return { proc, port, baseUrl, getLogs: () => logsBuf };
      }
    } catch {
      await new Promise(r => setTimeout(r, 100));
    }
  }
  proc.kill("SIGKILL");
  throw new Error(`Backend failed to start on ${baseUrl}: ${logsBuf}`);
}

async function startCaptureProxy(targetHost, targetPort) {
  const captured = [];
  const allCaptured = [];
  let faultInjector = null;
  const record = (entry) => {
    captured.push(entry);
    allCaptured.push(entry);
  };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks);
      const bodyText = rawBody.toString("utf8");
      if (faultInjector) {
        const injected = faultInjector({ method: req.method, url: req.url, bodyText });
        if (injected) {
          record({
            ts: Date.now(),
            method: req.method,
            url: req.url,
            headers: { ...req.headers },
            bodyText,
            statusCode: injected.statusCode,
            respText: injected.body
          });
          res.writeHead(injected.statusCode, { "Content-Type": "application/json" });
          res.end(injected.body);
          return;
        }
      }

      const headersCopy = { ...req.headers };
      headersCopy.host = `${targetHost}:${targetPort}`;
      const proxyReq = http.request(
        {
          hostname: targetHost,
          port: targetPort,
          path: req.url,
          method: req.method,
          headers: headersCopy
        },
        (proxyRes) => {
          const respChunks = [];
          proxyRes.on("data", c => respChunks.push(c));
          proxyRes.on("end", () => {
            const rawResp = Buffer.concat(respChunks);
            record({
              ts: Date.now(),
              method: req.method,
              url: req.url,
              headers: { ...req.headers },
              bodyText,
              statusCode: proxyRes.statusCode,
              respText: req.url.startsWith("/api/") ? rawResp.toString("utf8") : `<${rawResp.length} bytes>`
            });
            res.writeHead(proxyRes.statusCode, proxyRes.headers);
            res.end(rawResp);
          });
        }
      );
      proxyReq.on("error", err => {
        res.writeHead(502, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `Proxy error: ${err.message}` }));
      });
      if (rawBody.length > 0) proxyReq.write(rawBody);
      proxyReq.end();
    });
  });

  await new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  return {
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    captured,
    allCaptured,
    setFaultInjector(fn) { faultInjector = fn; },
    clear() { captured.length = 0; },
    close() { return new Promise(resolve => server.close(resolve)); }
  };
}

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
  }

  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", evt => {
      const msg = JSON.parse(String(evt.data));
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true
    });
    if (res.exceptionDetails) {
      const desc = res.exceptionDetails.exception?.description || res.exceptionDetails.text || "JS exception";
      throw new Error(`Browser eval error: ${desc}`);
    }
    return res.result ? res.result.value : undefined;
  }

  async waitFor(predicateExpr, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
      try {
        const ok = await this.eval(`Boolean(${predicateExpr})`);
        if (ok) return true;
        lastErr = null;
      } catch (err) {
        lastErr = err;
      }
      await new Promise(r => setTimeout(r, 80));
    }
    throw lastErr || new Error(`Timed out waiting for: ${predicateExpr}`);
  }

  async setFileInput(selector, filePath) {
    const doc = await this.send("DOM.getDocument", { depth: -1 });
    const q = await this.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector });
    assert.ok(q && q.nodeId > 0, `Could not find file input ${selector}`);
    await this.send("DOM.setFileInputFiles", { nodeId: q.nodeId, files: [filePath] });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function launchChromiumPage(initialUrl) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_chr_mig_"));
  const proc = spawn(
    "chromium",
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      initialUrl
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let stderr = "";
  const wsBrowserUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Chromium launch timeout: ${stderr}`)), 12000);
    proc.stderr.on("data", chunk => {
      stderr += chunk.toString();
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on("exit", code => {
      clearTimeout(timer);
      reject(new Error(`Chromium exited early (${code}): ${stderr}`));
    });
  });

  const debugOrigin = wsBrowserUrl.replace(/^ws:/, "http:").match(/^http:\/\/[^/]+/)[0];
  let pageTarget = null;
  for (let i = 0; i < 40; i += 1) {
    const targets = await (await fetch(`${debugOrigin}/json/list`)).json();
    pageTarget = targets.find(t => t.type === "page" && t.webSocketDebuggerUrl);
    if (pageTarget) break;
    await new Promise(r => setTimeout(r, 100));
  }
  if (!pageTarget) {
    proc.kill("SIGKILL");
    throw new Error("No Chromium page target found");
  }

  const cdp = new CDPClient(pageTarget.webSocketDebuggerUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("DOM.enable");

  return {
    cdp,
    async cleanup() {
      cdp.close();
      proc.kill("SIGKILL");
      await new Promise(r => setTimeout(r, 150));
      fs.rmSync(userDataDir, { recursive: true, force: true });
    }
  };
}

function makeExtensionHarness(serverUrl) {
  let messageListener = null;
  const localStore = { serverUrl };
  const sessionStore = {};
  const makeStorage = store => ({
    async get(keys) {
      if (keys == null) return { ...store };
      if (typeof keys === "string") return keys in store ? { [keys]: store[keys] } : {};
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) if (k in store) out[k] = store[k];
        return out;
      }
      return {};
    },
    async set(obj) { Object.assign(store, obj); },
    async remove(keys) {
      for (const k of (Array.isArray(keys) ? keys : [keys])) delete store[k];
    }
  });

  const extOrigin = "chrome-extension://legacymigqaextoriginid";
  const wrappedFetch = async (url, options = {}) => {
    const headers = { ...(options.headers || {}), Origin: extOrigin };
    return fetch(url, { ...options, headers });
  };

  const ctx = {
    console,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    AbortController,
    Uint8Array,
    ArrayBuffer,
    crypto: crypto.webcrypto,
    btoa: str => Buffer.from(str, "binary").toString("base64"),
    atob: b64 => Buffer.from(b64, "base64").toString("binary"),
    setTimeout,
    clearTimeout,
    fetch: wrappedFetch,
    importScripts: (...paths) => {
      for (const rel of paths) {
        const code = fs.readFileSync(path.join(repoRoot, "extension", rel), "utf8");
        vm.runInContext(code, ctx, { filename: rel });
      }
    },
    chrome: {
      runtime: {
        id: "legacymigqaextoriginid",
        onMessage: { addListener: fn => { messageListener = fn; } },
        onStartup: { addListener: () => {} }
      },
      storage: {
        local: makeStorage(localStore),
        session: Object.assign(makeStorage(sessionStore), { setAccessLevel: async () => {} })
      },
      alarms: { create: () => {}, clear: async () => true, onAlarm: { addListener: () => {} } },
      action: { setBadgeText: () => {} },
      tabs: { query: (_q, cb) => cb([]), sendMessage: () => {} }
    }
  };
  ctx.globalThis = ctx;
  ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(repoRoot, "extension/background.js"), "utf8"), ctx, {
    filename: "extension/background.js"
  });

  return {
    send(request) {
      return new Promise(resolve => {
        messageListener(
          request,
          { id: "legacymigqaextoriginid", url: `${extOrigin}/popup/popup.html` },
          resolve
        );
      });
    }
  };
}

function assertZeroSecretsInText(haystack, forbiddenSecrets, contextLabel) {
  for (const sec of forbiddenSecrets) {
    if (!sec) continue;
    const b64Sec = Buffer.from(sec, "utf8").toString("base64");
    assert.equal(
      haystack.includes(sec) || haystack.includes(b64Sec),
      false,
      `[${contextLabel}] Secret leaked (${sec.slice(0, 6)}...)`
    );
  }
}

console.log("\n=== Item #32 Path B Browser E2EE & Wire-Capture Suite ===");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_pathb_e2ee_"));
let backend = null;
let proxy = null;
let browser = null;

try {
  await test("WebCrypto helpers: iteration fallback [parsed, 250k, 600k], canonical JSON, export bundle SHA-256 & Rust normalization", async () => {
    const pw = "HelperCheckPass!2026";
    // 1. Mismatched header iteration count (header says 600000 while key derived at 250000, and vice versa)
    const salt250 = Au1Crypto.randomBytes(32);
    const key250 = await Au1Crypto.deriveVaultKey(pw, salt250, 250000, false);
    const env250HeaderMismatch = await Au1Crypto.encryptVaultEnvelope(
      { version: 1, items: [{ id: "m1", title: "Mismatch250" }], folders: ["Personal"] },
      key250,
      { algorithm: "PBKDF2-HMAC-SHA256", salt_base64: Au1Crypto.bytesToBase64(salt250), iterations: 600000 }
    );
    const dec250 = await Au1Crypto.decryptVaultEnvelope(env250HeaderMismatch, pw);
    assert.equal(dec250.vault.items[0].title, "Mismatch250");

    const salt600 = Au1Crypto.randomBytes(32);
    const key600 = await Au1Crypto.deriveVaultKey(pw, salt600, 600000, false);
    const env600HeaderMismatch = await Au1Crypto.encryptVaultEnvelope(
      { version: 1, items: [{ id: "m2", title: "Mismatch600" }], folders: ["Personal"] },
      key600,
      { algorithm: "PBKDF2-HMAC-SHA256", salt_base64: Au1Crypto.bytesToBase64(salt600), iterations: 250000 }
    );
    const dec600 = await Au1Crypto.decryptVaultEnvelope(env600HeaderMismatch, pw);
    assert.equal(dec600.vault.items[0].title, "Mismatch600");

    // 2. Canonical JSON parity with Python sort_keys=True, separators=(",",":") including Thai Unicode
    const sampleObj = { z: 1, a: { y: "ภาษาไทย", x: [true, null, { b: 2, a: 3 }] } };
    const pyCanon = execFileSync(
      "python3",
      ["-c", `import json, sys; print(json.dumps(json.loads(sys.stdin.read()), sort_keys=True, separators=(",", ":")), end="")`],
      { input: JSON.stringify(sampleObj), encoding: "utf8" }
    );
    assert.equal(Au1Crypto.canonicalJsonStringify(sampleObj), pyCanon);

    // 3. Bundle verification + tamper & plaintext key rejection
    const pyBundle = JSON.parse(execFileSync(
      "python3",
      [
        "-c",
        `
import json, sys
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.legacy_crypto import encrypt_vault
from app.migrate_legacy import build_legacy_export_bundle
env, _, _ = encrypt_vault({"version": 1, "items": []}, password=${JSON.stringify(pw)}, iterations=250000)
env["format"] = "otter-vault-v1"
bundle = build_legacy_export_bundle(kind="multi_user_db", envelope=env, legacy_username="helper_u", legacy_state="legacy_pre_zk", had_totp_enabled=True, created_at=1, updated_at=2)
print(json.dumps(bundle))
`
      ],
      { encoding: "utf8" }
    ));
    const verified = await Au1Crypto.verifyLegacyExportBundle(pyBundle);
    assert.equal(verified.source.had_totp_enabled, true);

    const tampered = structuredClone(pyBundle);
    tampered.envelope.ciphertext_base64 = "A" + tampered.envelope.ciphertext_base64.slice(1);
    await assert.rejects(() => Au1Crypto.verifyLegacyExportBundle(tampered), /sha-256|mismatch/i);

    const plaintextContaminated = structuredClone(pyBundle);
    plaintextContaminated.envelope.items = [];
    await assert.rejects(() => Au1Crypto.verifyLegacyExportBundle(plaintextContaminated), /forbidden|plaintext/i);

    // 4. Rust normalization + prototype pollution strip
    const hostileRaw = JSON.parse(`{
      "version": 1,
      "__proto__": {"polluted": true},
      "constructor": {"bad": 1},
      "prototype": {"bad": 2},
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": "2026-01-02T00:00:00Z",
      "items": [
        {
          "id": "rust-login-1",
          "title": "Rust Login",
          "notes": "legacy note",
          "created_at": "2026-01-01T00:00:00Z",
          "updated_at": "2026-01-02T00:00:00Z",
          "payload": {
            "kind": "login",
            "data": {
              "username": "rustuser",
              "password": "RustItemPass!1",
              "url": "https://rust.example",
              "totp_secret": "JBSWY3DPEHPK3PXP",
              "__proto__": {"innerPollute": true}
            }
          }
        },
        {
          "id": "rust-file-1",
          "title": "Keyfile",
          "payload": {
            "kind": "file",
            "data": {
              "filename": "key.txt",
              "mime_type": "text/plain",
              "data_base64": "aGVsbG8="
            }
          }
        }
      ]
    }`);
    const normalized = Au1Crypto.normalizeMigratedVault(hostileRaw);
    assert.equal(({}).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(normalized, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(normalized, "constructor"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(normalized, "prototype"), false);
    assert.equal(normalized.items[0].type, "login");
    assert.equal(normalized.items[0].username, "rustuser");
    assert.equal(normalized.items[0].totp, "JBSWY3DPEHPK3PXP");
    assert.equal(Object.prototype.hasOwnProperty.call(normalized.items[0], "__proto__"), false);
    assert.equal(normalized.items[1].type, "note");
    assert.equal(normalized.items[1].attachments[0].size, 5);
    assert.equal(normalized.items[1].attachments[0].data, "data:text/plain;base64,aGVsbG8=");
  });

  // Seed isolated server DB with legacy account + export .au1legacy.json + create second Rust .enc
  const legacyUser = "alice_legacy";
  const newZkUser = "alice_zk";
  const legacyPw = "LegacyVaultPw!250k";
  const newZkPw = "NewZKMasterPass!2026";
  const legacyTotpSecret = "JBSWY3DPEHPK3PXP";
  const sentinelTitle = "LegacyVaultSentinel_8821";
  const sentinelPassword = "LegacySecretPass!99";
  const rustEncPw = "RustEncVaultPw!77";
  const rustSentinelTitle = "RustEncSentinel_7741";
  const rustSentinelPass = "RustEncPass!77";

  const bundlePath = path.join(tmpDir, "alice_legacy.au1legacy.json");
  const tamperedBundlePath = path.join(tmpDir, "alice_legacy.tampered.au1legacy.json");
  const rustEncPath = path.join(tmpDir, "rust_legacy.enc");

  execFileSync(
    "python3",
    [
      "-c",
      `
import base64, json, os, sqlite3, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.server import init_db, get_db

os.environ["AU1_DATA_DIR"] = ${JSON.stringify(tmpDir)}
init_db()

def make_otter_env(vault_obj, pw):
    salt = os.urandom(32)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=250000).derive(pw.encode("utf-8"))
    iv = os.urandom(12)
    ct_tag = AESGCM(key).encrypt(iv, json.dumps(vault_obj).encode("utf-8"), b"otter-vault-v1")
    return salt, {
        "version": 1,
        "format": "otter-vault-v1",
        "kdf": {"algorithm": "PBKDF2-HMAC-SHA256", "salt_base64": base64.b64encode(salt).decode("ascii"), "iterations": 250000},
        "cipher": {"algorithm": "AES-256-GCM", "iv_base64": base64.b64encode(iv).decode("ascii"), "tag_base64": base64.b64encode(ct_tag[-16:]).decode("ascii")},
        "ciphertext_base64": base64.b64encode(ct_tag[:-16]).decode("ascii"),
        "meta": {"last_modified": 1732500000, "item_count": len(vault_obj["items"])}
    }

salt_blob, leg_env = make_otter_env({
    "version": 1,
    "items": [
        {
            "id": "leg-item-1",
            "type": "login",
            "title": ${JSON.stringify(sentinelTitle)},
            "username": "sentinel_user",
            "password": ${JSON.stringify(sentinelPassword)},
            "url": "https://legacy-bank.example",
            "folder": "Finance",
            "created_at": 1732000000,
            "updated_at": 1732500000,
        }
    ],
    "folders": ["Personal", "Work", "Finance", "Social"],
    "created_at": 1732000000,
    "updated_at": 1732500000,
}, ${JSON.stringify(legacyPw)})

with get_db() as conn:
    conn.execute(
        "INSERT INTO users (username, salt, envelope, created_at, updated_at, totp_secret, totp_enabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (${JSON.stringify(legacyUser)}, salt_blob, json.dumps(leg_env), 1732000000.0, 1732500000.0, ${JSON.stringify(legacyTotpSecret)}, 1),
    )
    conn.commit()

_, rust_env = make_otter_env({
    "version": 1,
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-02T00:00:00Z",
    "items": [
        {
            "id": "rust-enc-1",
            "title": ${JSON.stringify(rustSentinelTitle)},
            "notes": "Rust encrypted note",
            "payload": {
                "kind": "login",
                "data": {
                    "username": "rust_imported",
                    "password": ${JSON.stringify(rustSentinelPass)},
                    "url": "https://rust-enc.example"
                }
            }
        }
    ]
}, ${JSON.stringify(rustEncPw)})
with open(${JSON.stringify(rustEncPath)}, "w", encoding="utf-8") as f:
    json.dump(rust_env, f)
`
    ],
    { env: { ...process.env, AU1_DATA_DIR: tmpDir }, encoding: "utf8" }
  );

  // Export .au1legacy.json via Path A CLI
  execFileSync(
    "python3",
    ["-m", "app.migrate_legacy", "--data-dir", tmpDir, "--export-legacy", "--username", legacyUser, "--out", bundlePath, "--json"],
    { cwd: repoRoot, encoding: "utf8" }
  );

  // Create tampered bundle
  const tamperedObj = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
  tamperedObj.envelope.ciphertext_base64 = (tamperedObj.envelope.ciphertext_base64[0] === "A" ? "B" : "A") + tamperedObj.envelope.ciphertext_base64.slice(1);
  fs.writeFileSync(tamperedBundlePath, JSON.stringify(tamperedObj), "utf8");

  backend = await startBackendServer(tmpDir, { ALLOWED_ORIGINS: "*" });
  proxy = await startCaptureProxy("127.0.0.1", backend.port);
  browser = await launchChromiumPage(`${proxy.baseUrl}/`);
  await browser.cdp.waitFor('typeof isVaultLocked === "function" && typeof Au1Crypto.verifyLegacyExportBundle === "function"');

  let recoveredKeyStr = "";

  await test("Anti-enumeration login parity: unknown vs legacy user yield identical error & hint, zero legacy endpoint calls", async () => {
    const { cdp } = browser;
    proxy.clear();

    await cdp.eval(`
      document.getElementById("authUsernameInput").value = "nonexistent_ghost_user_88";
      document.getElementById("masterPasswordInput").value = "WrongGuess!1234";
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError").style.display === "flex"');
    const unknownState = await cdp.eval(`({
      err: document.getElementById("unlockError").innerText.trim(),
      hintVisible: document.getElementById("authLegacyHintRow").style.display !== "none",
      hintText: document.getElementById("authLegacyHintText").innerText.trim()
    })`);

    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(legacyUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(legacyPw)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError").style.display === "flex"');
    const legacyState = await cdp.eval(`({
      err: document.getElementById("unlockError").innerText.trim(),
      hintVisible: document.getElementById("authLegacyHintRow").style.display !== "none",
      hintText: document.getElementById("authLegacyHintText").innerText.trim()
    })`);

    assert.equal(legacyState.err, unknownState.err, "Failed login error must be identical for unknown vs legacy user");
    assert.equal(unknownState.hintVisible, true);
    assert.equal(legacyState.hintVisible, true);
    assert.equal(legacyState.hintText, unknownState.hintText);
    assert.equal(
      proxy.captured.some(r => r.url.startsWith("/api/auth/login") || r.url.startsWith("/api/vault/unlock")),
      false,
      "Must never call legacy plaintext login/unlock endpoints"
    );
  });

  await test("Deep-link /?action=migrate-legacy, SHA-256 tamper rejection, 100% offline Step 1 decrypt & 2FA notice", async () => {
    const { cdp } = browser;
    await cdp.eval(`window.location.href = ${JSON.stringify(`${proxy.baseUrl}/?action=migrate-legacy`)}`);
    await cdp.waitFor('document.getElementById("authLegacyMigrateContainer")?.style.display === "flex"');

    // 0. Verify browser inline Au1Crypto exports + >15 MiB file guard before JSON.parse
    const browserCryptoCheck = await cdp.eval(`(async () => {
      const hasApis = typeof Au1Crypto.canonicalJsonStringify === "function" &&
        typeof Au1Crypto.verifyLegacyExportBundle === "function" &&
        typeof Au1Crypto.normalizeMigratedVault === "function";
      await handleLegacyMigFileSelect({ files: [{ name: "huge.json", size: 16 * 1024 * 1024 }] });
      const sizeErr = document.getElementById("legacyMigStep1Error").innerText;
      const decDisabled = document.getElementById("btnLegacyMigDecrypt").disabled;
      const normCheck = Au1Crypto.normalizeMigratedVault(JSON.parse('{"version":1,"__proto__":{"p":1},"items":[{"id":"x","title":"T","payload":{"kind":"note","data":{"content":"hello"}}}]}'));
      return {
        hasApis,
        sizeErr,
        decDisabled,
        noteText: normCheck.items[0].notes,
        hasProto: Object.prototype.hasOwnProperty.call(normCheck, "__proto__")
      };
    })()`);
    assert.equal(browserCryptoCheck.hasApis, true);
    assert.match(browserCryptoCheck.sizeErr, /15 MiB/);
    assert.equal(browserCryptoCheck.decDisabled, true);
    assert.equal(browserCryptoCheck.noteText, "hello");
    assert.equal(browserCryptoCheck.hasProto, false);

    // 1. Tampered bundle rejected by SHA-256 before password prompt can decrypt
    await cdp.setFileInput("#legacyMigFileInput", tamperedBundlePath);
    await cdp.waitFor('document.getElementById("legacyMigStep1Error").style.display === "flex"');
    const tamperState = await cdp.eval(`({
      err: document.getElementById("legacyMigStep1Error").innerText,
      decryptDisabled: document.getElementById("btnLegacyMigDecrypt").disabled
    })`);
    assert.match(tamperState.err, /SHA-256|tampered|mismatch/i);
    assert.equal(tamperState.decryptDisabled, true);

    // 2. Valid bundle decrypts locally with ZERO network requests
    proxy.clear();
    await cdp.setFileInput("#legacyMigFileInput", bundlePath);
    await cdp.waitFor('document.getElementById("btnLegacyMigDecrypt").disabled === false');
    await cdp.eval(`
      document.getElementById("legacyMigPasswordInput").value = ${JSON.stringify(legacyPw)};
      handleLegacyMigDecrypt();
    `);
    await cdp.waitFor('document.getElementById("legacyMigStep2Panel").style.display === "block"');

    assert.equal(proxy.captured.length, 0, `Expected ZERO network requests during Step 1 offline decrypt, got ${proxy.captured.length}`);
    const step2State = await cdp.eval(`({
      summary: document.getElementById("legacyMigDecryptedSummary").innerText,
      totpNoticeVisible: document.getElementById("legacyMig2faNotice").style.display === "block",
      prefilledUser: document.getElementById("legacyMigNewUsername").value,
      pwCleared: document.getElementById("legacyMigPasswordInput").value === "",
      hasRecKey: document.getElementById("legacyMigRecoveryKeyDisplay").value.startsWith("au1rk1_"),
      recKeyVal: document.getElementById("legacyMigRecoveryKeyDisplay").value
    })`);
    assert.match(step2State.summary, /1 items/);
    assert.equal(step2State.totpNoticeVisible, true);
    assert.equal(step2State.prefilledUser, legacyUser);
    assert.equal(step2State.pwCleared, true);
    assert.equal(step2State.hasRecKey, true);
    recoveredKeyStr = step2State.recKeyVal;
  });

  await test("Step 2: 409 preserves vault in RAM, 500 on first PUT /api/vault/blob retries cleanly without double-registering, Extension unlocks", async () => {
    const { cdp } = browser;
    proxy.clear();

    // Attempt registration with conflicting legacy username -> 409 preserves decrypted vault in RAM
    await cdp.eval(`
      document.getElementById("legacyMigNewPassword").value = ${JSON.stringify(newZkPw)};
      document.getElementById("legacyMigConfirmPassword").value = ${JSON.stringify(newZkPw)};
      document.getElementById("legacyMigRecoverySavedChk").checked = true;
      document.getElementById("legacyMigRecoveryVerifyInput").value = ${JSON.stringify(recoveredKeyStr)};
      handleLegacyMigSubmit();
    `);
    await cdp.waitFor('document.getElementById("legacyMigStep2Error").style.display === "flex"');
    const conflictState = await cdp.eval(`({
      err: document.getElementById("legacyMigStep2Error").innerText,
      step2Visible: document.getElementById("legacyMigStep2Panel").style.display === "block",
      vaultStillInRam: Boolean(legacyMigFlowSession && legacyMigFlowSession.normalizedVault && legacyMigFlowSession.normalizedVault.items.length === 1)
    })`);
    assert.match(conflictState.err, /already taken|reserved/i);
    assert.equal(conflictState.step2Visible, true);
    assert.equal(conflictState.vaultStillInRam, true);

    // Arm fault injector to fail the FIRST PUT /api/vault/blob with 500
    let injectedPut500 = false;
    proxy.setFaultInjector(({ method, url }) => {
      if (!injectedPut500 && method === "PUT" && url === "/api/vault/blob") {
        injectedPut500 = true;
        return { statusCode: 500, body: JSON.stringify({ error: "Simulated storage 500 fault" }) };
      }
      return null;
    });

    await cdp.eval(`
      document.getElementById("legacyMigNewUsername").value = ${JSON.stringify(newZkUser)};
      handleLegacyMigSubmit();
    `);
    await cdp.waitFor('document.getElementById("btnLegacyMigRetryUpload").style.display !== "none"');
    assert.equal(injectedPut500, true);
    assert.equal(proxy.captured.filter(r => r.url === "/api/auth/zk/register" && r.statusCode === 200).length, 1);

    // Clear fault injector & click Retry Encrypted Upload -> 200 without re-registering
    proxy.setFaultInjector(null);
    await cdp.eval('document.getElementById("btnLegacyMigRetryUpload").click();');
    await cdp.waitFor("!isVaultLocked()");

    assert.equal(
      proxy.captured.filter(r => r.url === "/api/auth/zk/register").length,
      2,
      "Only original 409 + 200 registration calls (no double registration on retry)"
    );
    assert.equal(
      proxy.captured.filter(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 200).length,
      1
    );

    const webUnlockedState = await cdp.eval(`(async () => {
      let clipWritten = null;
      let clipTimeoutMs = null;
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (v) => { clipWritten = v; },
          readText: async () => clipWritten || ""
        }
      });
      const origSetTimeout = window.setTimeout;
      window.setTimeout = (fn, ms, ...args) => {
        if (ms === 30000) clipTimeoutMs = ms;
        return origSetTimeout(fn, ms, ...args);
      };
      setLanguage("th");
      await renderItemDetail(vaultItems[0].id);
      const pwEntry = detailCopyEntries.find(e => e.value === ${JSON.stringify(sentinelPassword)});
      if (pwEntry) {
        copyText(pwEntry.value, pwEntry.label, pwEntry.isSensitive);
        await new Promise(r => origSetTimeout(r, 30));
      }
      const thaiToast = document.getElementById("toastMsg").innerText;
      window.setTimeout = origSetTimeout;
      setLanguage("en");
      return {
        user: currentUsername,
        titles: vaultItems.map(i => i.title),
        passwords: vaultItems.map(i => i.password),
        post2faBannerVisible: document.getElementById("postMigration2faBanner").style.display === "flex",
        tempCleared: legacyMigFlowSession === null && legacyMigPendingUpload === null,
        pwEntrySensitive: Boolean(pwEntry && pwEntry.isSensitive === true),
        clipTimeoutMs,
        thaiToast
      };
    })()`);
    assert.equal(webUnlockedState.user, newZkUser);
    assert.ok(webUnlockedState.titles.includes(sentinelTitle));
    assert.ok(webUnlockedState.passwords.includes(sentinelPassword));
    assert.equal(webUnlockedState.post2faBannerVisible, true);
    assert.equal(webUnlockedState.tempCleared, true);
    assert.equal(webUnlockedState.pwEntrySensitive, true);
    assert.equal(webUnlockedState.clipTimeoutMs, 30000, "Thai UI password copy must schedule 30s clipboard auto-clear");
    assert.match(webUnlockedState.thaiToast, /30 วินาที/);

    // Extension background.js can unlock the migrated ZK account cleanly
    const ext = makeExtensionHarness(proxy.baseUrl);
    const extUnlock = await ext.send({ action: "unlock", username: newZkUser, password: newZkPw });
    assert.equal(extUnlock.success, true, `Extension unlock failed: ${extUnlock.error}`);
    const extItemsRes = await ext.send({ action: "getItems" });
    assert.equal(extItemsRes.success, true);
    const extSentinel = extItemsRes.items.find(i => i.title === sentinelTitle);
    assert.ok(extSentinel, "Extension must read sentinel item migrated by Path B");
    assert.equal(extSentinel.password, sentinelPassword);
  });

  await test("#importModal 'au1password-encrypted' decrypts .enc locally and saves via PUT /api/vault/blob", async () => {
    const { cdp } = browser;
    await cdp.eval('openImportModal("au1password-encrypted");');
    await cdp.waitFor('document.getElementById("importModal").classList.contains("active")');

    await cdp.setFileInput("#importFileInput", rustEncPath);
    await cdp.waitFor('document.getElementById("importEncryptedAuthBox").style.display === "block"');

    proxy.clear();
    await cdp.eval(`
      document.getElementById("importEncryptedPassInput").value = ${JSON.stringify(rustEncPw)};
      handleImportEncryptedDecrypt();
    `);
    await cdp.waitFor('document.getElementById("importPreviewBox").style.display === "block"');
    assert.equal(proxy.captured.length, 0, "Expected ZERO network calls during #importModal encrypted local decrypt");

    await cdp.eval('document.getElementById("btnConfirmImport").click();');
    await cdp.waitFor('!document.getElementById("importModal").classList.contains("active")');

    assert.equal(
      proxy.captured.some(r => r.url.includes("/api/vault/import")),
      false,
      "Must NEVER call /api/vault/import from ZK session"
    );
    assert.equal(
      proxy.captured.filter(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 200).length,
      1
    );

    const titles = await cdp.eval("vaultItems.map(i => i.title)");
    assert.ok(titles.includes(rustSentinelTitle));
    assert.ok(titles.includes(sentinelTitle));

    // Verify extension sees both items after reload/pull
    const ext = makeExtensionHarness(proxy.baseUrl);
    const extUnlock = await ext.send({ action: "unlock", username: newZkUser, password: newZkPw });
    assert.equal(extUnlock.success, true);
    const extItemsRes = await ext.send({ action: "getItems" });
    const importedExt = extItemsRes.items.find(i => i.title === rustSentinelTitle);
    assert.ok(importedExt);
    assert.equal(importedExt.password, rustSentinelPass);
  });

  await test("Wire-Capture & Server Log Zero-Knowledge Invariant: zero secrets in HTTP traffic or server logs", async () => {
    const rawKeyB64 = await browser.cdp.eval("activeVaultKeyB64");
    const forbidden = [
      legacyPw,
      newZkPw,
      rustEncPw,
      legacyTotpSecret,
      sentinelTitle,
      sentinelPassword,
      rustSentinelTitle,
      rustSentinelPass,
      recoveredKeyStr,
      rawKeyB64
    ];
    assert.ok(proxy.allCaptured.length > 0, "Expected captured HTTP requests");
    for (const req of proxy.allCaptured) {
      const wireDump = `${req.method} ${req.url}\n${JSON.stringify(req.headers)}\n${req.bodyText}\n${req.respText}`;
      assertZeroSecretsInText(wireDump, forbidden, `${req.method} ${req.url}`);
    }
    assertZeroSecretsInText(backend.getLogs(), forbidden, "server stdout/stderr");
  });
} finally {
  if (browser) await browser.cleanup();
  if (proxy) await proxy.close();
  if (backend?.proc) {
    backend.proc.kill("SIGTERM");
    await new Promise(r => setTimeout(r, 200));
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log(`\nLegacy Migration Path B E2EE Summary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
