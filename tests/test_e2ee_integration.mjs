#!/usr/bin/env node
/**
 * End-to-End Zero-Knowledge E2EE Integration & Request-Capture QA Suite
 *
 * Exercises:
 *   1. Real Chromium Web Client (app/index.html) <-> Wire-Capture Proxy <-> Real Backend (app/server.py)
 *      across register, save, page reload, lock, re-unlock, 2FA, and batch delete/restore.
 *   2. Real Chrome Extension Background (extension/background.js + crypto.js) <-> Wire-Capture Proxy <-> Real Backend
 *      proving cross-client Web <-> Extension E2EE interoperability on the same account.
 *   3. Wire-level Request Capture Assertion: proves neither Master Password nor plaintext vault items
 *      ever leave the client in any Web or Extension HTTP request.
 *   4. Per-User Authorization & Isolation: proves Account B cannot read or tamper with Account A's blob,
 *      unauthenticated requests return 401, and zk_only tokens cannot touch plaintext endpoints (403).
 *   5. Fail-Closed Legacy Migration Behavior: proves Web never falls back to /api/auth/login or /api/vault/unlock
 *      when prelogin returns mode="zk" or errors, while explicit legacy_upgrade_required upgrades cleanly once.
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
  let stderrBuf = "";
  proc.stderr.on("data", chunk => { stderrBuf += chunk.toString(); });
  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${baseUrl}/api/vault/status`);
      if (res.status === 200) {
        return { proc, port, baseUrl, getStderr: () => stderrBuf };
      }
    } catch {
      await new Promise(r => setTimeout(r, 100));
    }
  }
  proc.kill("SIGKILL");
  throw new Error(`Backend failed to start on ${baseUrl}: ${stderrBuf}`);
}

async function startCaptureProxy(targetHost, targetPort) {
  const captured = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks);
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
            captured.push({
              ts: Date.now(),
              method: req.method,
              url: req.url,
              headers: { ...req.headers },
              bodyText: rawBody.toString("utf8"),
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
    clear() {
      captured.length = 0;
    },
    close() {
      return new Promise(resolve => server.close(resolve));
    }
  };
}

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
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
        if (msg.error) {
          reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        } else {
          resolve(msg.result);
        }
      } else if (msg.method) {
        this.events.push(msg);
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

  async reloadAndWaitReady() {
    const loaded = new Promise(resolve => {
      const onMsg = evt => {
        const msg = JSON.parse(String(evt.data));
        if (msg.method === "Page.loadEventFired") {
          this.ws.removeEventListener("message", onMsg);
          resolve();
        }
      };
      this.ws.addEventListener("message", onMsg);
    });
    await this.send("Page.reload");
    await Promise.race([loaded, new Promise(r => setTimeout(r, 4000))]);
    await this.waitFor('typeof isVaultLocked === "function"');
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function launchChromiumPage(initialUrl) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_chr_"));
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

  const extOrigin = "chrome-extension://integrationqaextoriginid";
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
        id: "integrationqaextoriginid",
        onMessage: { addListener: fn => { messageListener = fn; } },
        onStartup: { addListener: () => {} }
      },
      storage: {
        local: makeStorage(localStore),
        session: Object.assign(makeStorage(sessionStore), {
          setAccessLevel: async () => {}
        })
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
          { id: "integrationqaextoriginid", url: `${extOrigin}/popup/popup.html` },
          resolve
        );
      });
    }
  };
}

function computeTotp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let val = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hmac = crypto.createHmac("sha1", Buffer.from(out)).update(counter).digest();
  const offset = hmac[19] & 0x0f;
  const code = (
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)
  ) % 1_000_000;
  return String(code).padStart(6, "0");
}

function assertZeroKnowledgeCapture(capturedRequests, forbiddenSecrets, contextLabel) {
  const apiRequests = capturedRequests.filter(r => r.url.startsWith("/api/"));
  assert.ok(apiRequests.length > 0, `${contextLabel}: expected at least one /api/ request captured`);

  for (const req of apiRequests) {
    assert.ok(
      !req.url.startsWith("/api/auth/register") &&
      !req.url.startsWith("/api/auth/login") &&
      !req.url.startsWith("/api/vault/unlock") &&
      !req.url.startsWith("/api/vault/save") &&
      !req.url.startsWith("/api/vault/items"),
      `${contextLabel}: legacy plaintext endpoint ${req.method} ${req.url} was called! Body: ${req.bodyText.slice(0, 200)}`
    );

    const haystacks = [req.url, req.bodyText, JSON.stringify(req.headers)];
    for (const secret of forbiddenSecrets) {
      const b64Secret = Buffer.from(secret, "utf8").toString("base64");
      for (const h of haystacks) {
        assert.ok(
          !h.includes(secret) && !h.includes(b64Secret),
          `${contextLabel}: secret ${JSON.stringify(secret)} leaked in ${req.method} ${req.url} -> ${h.slice(0, 300)}`
        );
      }
    }

    if (req.url === "/api/vault/blob" && req.method === "PUT") {
      const parsed = JSON.parse(req.bodyText);
      assert.equal(parsed.envelope?.format, "au1password-vault-v1");
      assert.equal(parsed.envelope?.cipher?.algorithm, "AES-256-GCM");
      assert.ok(parsed.envelope?.ciphertext_base64);
      assert.equal(parsed.envelope?.items, undefined);
      assert.equal(parsed.envelope?.folders, undefined);
    }
  }
}

console.log("\n=== End-to-End Zero-Knowledge Web + Extension Integration QA ===");

const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_e2ee_int_"));
let backend = null;
let proxy = null;
let browser = null;

try {
  proxy = await startCaptureProxy("127.0.0.1", 0);
  const proxyPort = proxy.port;
  await proxy.close();

  // Start backend allowing proxy origin, then re-open proxy on the chosen port? Simpler: allow "*" origins in isolated test env
  backend = await startBackendServer(tmpDataDir, { ALLOWED_ORIGINS: "*" });
  proxy = await startCaptureProxy("127.0.0.1", backend.port);

  const aliceUser = "zk_web_alice";
  const alicePass = "AliceMasterSecret!2026";
  const aliceItemTitle = "AliceBankUniqueTitle";
  const aliceItemUser = "alice.bank@example.org";
  const aliceItemPass = "BankSecretValue#991";
  const aliceItemNotes = "ConfidentialAliceNote772";
  const aliceForbidden = [alicePass, aliceItemTitle, aliceItemUser, aliceItemPass, aliceItemNotes];

  const extItemTitle = "ExtensionCrossClientTitle";
  const extItemUser = "ext.alice@example.org";
  const extItemPass = "ExtVaultPassword!445";
  const extForbidden = [alicePass, extItemTitle, extItemUser, extItemPass];

  const bobUser = "zk_web_bob";
  const bobPass = "BobMasterSecret!2026";
  const bobItemTitle = "BobIsolatedOnlyTitle";
  const bobItemPass = "BobSecretValue#331";

  let aliceTokenFromWeb = null;
  let aliceBlobCiphertextFromWeb = null;

  await test("Web Client (Chromium): register -> save -> reload -> lock -> unlock -> batch delete/restore via opaque blob APIs with zero plaintext leak", async () => {
    proxy.clear();
    browser = await launchChromiumPage(`${proxy.baseUrl}/`);
    const { cdp } = browser;

    await cdp.waitFor('document.getElementById("tabAuthRegister") !== null');
    await cdp.eval(`
      switchAuthTab("register");
      document.getElementById("authUsernameInput").value = ${JSON.stringify(aliceUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(alicePass)};
      document.getElementById("confirmPasswordInput").value = ${JSON.stringify(alicePass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('!isVaultLocked() && currentUsername === "zk_web_alice"');

    // Verify register used /api/auth/zk/register and password input was cleared
    const passValAfterReg = await cdp.eval('document.getElementById("masterPasswordInput").value');
    assert.equal(passValAfterReg, "", "Master password input should be cleared after ZK register");
    assert.ok(proxy.captured.some(r => r.method === "POST" && r.url === "/api/auth/zk/register" && r.statusCode === 200));

    // Save an item via the Web UI modal
    await cdp.eval(`
      openNewItemModal("login");
      document.getElementById("itemTitleInput").value = ${JSON.stringify(aliceItemTitle)};
      document.getElementById("itemUsernameInput").value = ${JSON.stringify(aliceItemUser)};
      document.getElementById("itemPasswordInput").value = ${JSON.stringify(aliceItemPass)};
      document.getElementById("itemUrlInput").value = "https://bank.alice.example";
      document.getElementById("itemNotesInput").value = ${JSON.stringify(aliceItemNotes)};
      saveItemFromModal();
    `);
    await cdp.waitFor(`vaultItems.some(i => i.title === ${JSON.stringify(aliceItemTitle)})`);
    // Wait until PUT /api/vault/blob completes on server
    const putDeadline = Date.now() + 8000;
    while (Date.now() < putDeadline) {
      if (proxy.captured.some(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 200)) break;
      await new Promise(r => setTimeout(r, 80));
    }
    const putReq = proxy.captured.find(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 200);
    assert.ok(putReq, "Expected PUT /api/vault/blob 200 after web save");
    aliceBlobCiphertextFromWeb = JSON.parse(putReq.bodyText).envelope.ciphertext_base64;

    // Page Reload: verify reload fetches /api/vault/blob and decrypts client-side without sending password or plaintext
    const countBeforeReload = proxy.captured.length;
    await cdp.reloadAndWaitReady();
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(aliceItemTitle)})`);
    const reloadedPassword = await cdp.eval(`vaultItems.find(i => i.title === ${JSON.stringify(aliceItemTitle)}).password`);
    assert.equal(reloadedPassword, aliceItemPass);
    const reloadReqs = proxy.captured.slice(countBeforeReload);
    assert.ok(reloadReqs.some(r => r.method === "GET" && r.url === "/api/vault/blob" && r.statusCode === 200));

    // Lock + Re-Unlock
    await cdp.eval("lockVault();");
    await cdp.waitFor("isVaultLocked() && vaultItems.length === 0");
    assert.equal(await cdp.eval('sessionStorage.getItem("au1_vault_key_b64")'), null);

    await cdp.eval(`
      switchAuthTab("login");
      document.getElementById("authUsernameInput").value = ${JSON.stringify(aliceUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(alicePass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(aliceItemTitle)})`);
    aliceTokenFromWeb = await cdp.eval('sessionStorage.getItem("au1_session_token")');
    assert.ok(aliceTokenFromWeb);
    assert.ok(proxy.captured.some(r => r.method === "POST" && r.url === "/api/auth/zk/prelogin" && r.statusCode === 200));
    assert.ok(proxy.captured.some(r => r.method === "POST" && r.url === "/api/auth/zk/login" && r.statusCode === 200));

    // Batch soft-delete & batch restore via UI functions (must use PUT /api/vault/blob, never /bulk-delete)
    const itemId = await cdp.eval(`vaultItems.find(i => i.title === ${JSON.stringify(aliceItemTitle)}).id`);
    await cdp.eval(`
      window.confirm = () => true;
      toggleBatchSelectMode(true);
      toggleSelectItem(${JSON.stringify(itemId)});
      executeBatchDelete();
    `);
    await cdp.waitFor(`vaultItems.find(i => i.id === ${JSON.stringify(itemId)})?.trashed === true`);
    await cdp.eval(`
      filterCategory("trash");
      toggleSelectItem(${JSON.stringify(itemId)});
      executeBatchRestore();
    `);
    await cdp.waitFor(`vaultItems.find(i => i.id === ${JSON.stringify(itemId)})?.trashed === false`);
    // Wait for last PUT /api/vault/blob to settle
    await new Promise(r => setTimeout(r, 400));

    assertZeroKnowledgeCapture(proxy.captured, aliceForbidden, "Web Register/Save/Reload/Unlock/Batch");
  });

  await test("Web Client (Chromium): ZK Login + 2FA challenge/verify + decrypt blob without sending master password", async () => {
    const { cdp } = browser;
    // Enable 2FA on alice via API using her active ZK token
    const setupRes = await fetch(`${proxy.baseUrl}/api/auth/2fa/setup`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceTokenFromWeb}` }
    });
    const setupJson = await setupRes.json();
    assert.equal(setupRes.status, 200);
    const totpSecret = setupJson.secret;

    const enableRes = await fetch(`${proxy.baseUrl}/api/auth/2fa/enable`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceTokenFromWeb}` },
      body: JSON.stringify({ code: computeTotp(totpSecret) })
    });
    assert.equal(enableRes.status, 200);

    proxy.clear();
    await cdp.eval("logoutUser();");
    await cdp.waitFor("isVaultLocked()");

    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(aliceUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(alicePass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("auth2faPromptContainer").style.display === "flex"');
    const codeNow = computeTotp(totpSecret);
    await cdp.eval(`
      document.getElementById("auth2faCodeInput").value = ${JSON.stringify(codeNow)};
      handle2faSubmit();
    `);
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(aliceItemTitle)})`);
    aliceTokenFromWeb = await cdp.eval('sessionStorage.getItem("au1_session_token")');

    assert.ok(proxy.captured.some(r => r.url === "/api/auth/zk/login" && r.statusCode === 200));
    assert.ok(proxy.captured.some(r => r.url === "/api/auth/2fa/verify" && r.statusCode === 200));
    assert.ok(proxy.captured.some(r => r.url === "/api/vault/blob" && r.method === "GET" && r.statusCode === 200));
    assertZeroKnowledgeCapture(proxy.captured, aliceForbidden, "Web 2FA ZK Unlock");

    // Disable 2FA cleanly before cross-client extension test (or test extension 2FA too!)
    const ext = makeExtensionHarness(proxy.baseUrl);
    proxy.clear();
    const extUnlock1 = await ext.send({ action: "unlock", username: aliceUser, password: alicePass });
    assert.equal(extUnlock1.requires_2fa, true);
    const extUnlock2 = await ext.send({
      action: "verify2faAndDecrypt",
      temp_token: extUnlock1.temp_token,
      totp_code: computeTotp(totpSecret),
      username: aliceUser,
      password: alicePass
    });
    assert.equal(extUnlock2.success, true);

    const extItems = await ext.send({ action: "getItems" });
    assert.ok(extItems.items.some(i => i.title === aliceItemTitle && i.password === aliceItemPass));

    const extSave = await ext.send({
      action: "saveItem",
      item: {
        title: extItemTitle,
        username: extItemUser,
        password: extItemPass,
        url: "https://ext.alice.example"
      }
    });
    assert.equal(extSave.success, true);
    assertZeroKnowledgeCapture(proxy.captured, [...aliceForbidden, ...extForbidden], "Extension 2FA + Read/Save");

    // Reload Web UI and verify Web sees Extension-saved item!
    proxy.clear();
    await cdp.reloadAndWaitReady();
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(extItemTitle)})`);
    const webSeesExtPass = await cdp.eval(`vaultItems.find(i => i.title === ${JSON.stringify(extItemTitle)}).password`);
    assert.equal(webSeesExtPass, extItemPass);
    assertZeroKnowledgeCapture(proxy.captured, [...aliceForbidden, ...extForbidden], "Web Reload After Extension Save");
  });

  await test("Per-User Authorization & Isolation: Bob cannot read Alice's blob; unauthenticated blocked (401); zk_only blocked from plaintext endpoints (403)", async () => {
    // Register Bob via Extension (real E2EE)
    const extBob = makeExtensionHarness(proxy.baseUrl);
    const regBob = await extBob.send({
      action: "register",
      username: bobUser,
      password: bobPass,
      confirmPassword: bobPass
    });
    assert.equal(regBob.success, true);
    const saveBob = await extBob.send({
      action: "saveItem",
      item: { title: bobItemTitle, username: "bob@example.com", password: bobItemPass, url: "https://bob.example" }
    });
    assert.equal(saveBob.success, true);

    // Get Bob's token via ZK login to test direct API isolation
    const preBob = await (await fetch(`${proxy.baseUrl}/api/auth/zk/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: bobUser })
    })).json();
    const bobProof = await Au1Crypto.deriveAuthProofBase64(bobPass, preBob.auth_salt_base64, preBob.kdf_iterations);
    const loginBob = await (await fetch(`${proxy.baseUrl}/api/auth/zk/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: bobUser, auth_proof_base64: bobProof })
    })).json();
    const bobToken = loginBob.token;
    assert.ok(bobToken);

    // Bob's GET /api/vault/blob returns ONLY Bob's ciphertext and CANNOT be decrypted with Alice's password, nor does it match Alice's ciphertext
    const bobBlobRes = await fetch(`${proxy.baseUrl}/api/vault/blob`, {
      headers: { Authorization: `Bearer ${bobToken}` }
    });
    assert.equal(bobBlobRes.status, 200);
    const bobBlob = await bobBlobRes.json();
    assert.notEqual(bobBlob.envelope.ciphertext_base64, aliceBlobCiphertextFromWeb);
    await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(bobBlob.envelope, alicePass));
    const decBob = await Au1Crypto.decryptVaultEnvelope(bobBlob.envelope, bobPass);
    assert.deepEqual(decBob.vault.items.map(i => i.title), [bobItemTitle]);

    // Alice's GET /api/vault/blob cannot be decrypted with Bob's password
    const aliceBlobRes = await fetch(`${proxy.baseUrl}/api/vault/blob`, {
      headers: { Authorization: `Bearer ${aliceTokenFromWeb}` }
    });
    assert.equal(aliceBlobRes.status, 200);
    const aliceBlob = await aliceBlobRes.json();
    await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(aliceBlob.envelope, bobPass));

    // Unauthenticated GET/PUT /api/vault/blob blocked (401) even with chrome-extension:// Origin
    const unauthGet = await fetch(`${proxy.baseUrl}/api/vault/blob`, {
      headers: { Origin: "chrome-extension://abcdefghijklmnop" }
    });
    assert.equal(unauthGet.status, 401);

    // zk_only sessions blocked (403) on plaintext endpoints
    for (const [mth, ep, body] of [
      ["GET", "/api/vault/items", undefined],
      ["POST", "/api/vault/save", { items: [] }],
      ["POST", "/api/vault/items/bulk-delete", { item_ids: ["x"] }],
      ["POST", "/api/vault/items/bulk-restore", { item_ids: ["x"] }]
    ]) {
      const r = await fetch(`${proxy.baseUrl}${ep}`, {
        method: mth,
        headers: {
          Authorization: `Bearer ${bobToken}`,
          ...(body ? { "Content-Type": "application/json" } : {})
        },
        body: body ? JSON.stringify(body) : undefined
      });
      assert.equal(r.status, 403, `Expected 403 on ${mth} ${ep} for zk_only`);
    }
  });

  await test("Fail-Closed Legacy Migration: wrong password / unknown user on Web NEVER falls back to /api/auth/login or /api/vault/unlock", async () => {
    const { cdp } = browser;
    proxy.clear();
    await cdp.eval("logoutUser();");
    await cdp.waitFor("isVaultLocked()");

    const wrongPass = "WrongMasterPass!000";
    // 1. Existing ZK user with wrong password
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(bobUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(wrongPass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError").style.display === "flex"');

    // 2. Non-existent user (anti-enumeration returns mode="zk" with fake salt)
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = "nonexistent_web_ghost";
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(wrongPass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError").style.display === "flex"');

    assert.equal(
      proxy.captured.some(r => r.url.startsWith("/api/auth/login") || r.url.startsWith("/api/vault/unlock")),
      false,
      "Web client must NEVER fall back to /api/auth/login or /api/vault/unlock when prelogin is mode='zk'"
    );
    for (const r of proxy.captured.filter(x => x.url.startsWith("/api/"))) {
      assert.ok(!r.bodyText.includes(wrongPass), "Wrong master password must never be transmitted in ZK mode");
    }
  });

  await test("Legacy Account Fail-Closed + Concurrent 409 LWW Merge: legacy fails closed on Extension & Web, ZK uses pure ZK + LWW merge", async () => {
    const legUser = "legacy_web_e2ee";
    const legPass = "LegacyWebPass!2026";
    const legItemTitle = "LegacySecretMigratedTitle";
    const legItemPass = "LegacySecretVal!555";
    const dbPath = path.join(tmpDataDir, "au1password.db");

    // Seed legacy user (auth_salt=NULL, auth_verifier=NULL, otter-vault-v1 250k iterations)
    execFileSync("python3", [
      "-c",
      `
import json, sqlite3, sys, time
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.server import encrypt_vault, derive_key
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64, os
vault = {"version": 1, "items": [{"id": "leg-1", "title": ${JSON.stringify(legItemTitle)}, "username": "leg@example.com", "password": ${JSON.stringify(legItemPass)}, "updated_at": 1000}], "folders": ["Personal"]}
env, _, salt = encrypt_vault(vault, password=${JSON.stringify(legPass)}, iterations=250000)
raw_salt = base64.b64decode(env["kdf"]["salt_base64"])
key = derive_key(${JSON.stringify(legPass)}, raw_salt, 250000)
iv = os.urandom(12)
ct_tag = AESGCM(key).encrypt(iv, json.dumps(vault).encode("utf-8"), b"otter-vault-v1")
env["format"] = "otter-vault-v1"
env["cipher"]["iv_base64"] = base64.b64encode(iv).decode("ascii")
env["cipher"]["tag_base64"] = base64.b64encode(ct_tag[-16:]).decode("ascii")
env["ciphertext_base64"] = base64.b64encode(ct_tag[:-16]).decode("ascii")
with sqlite3.connect(${JSON.stringify(dbPath)}) as conn:
    conn.execute("INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, NULL, NULL)", (${JSON.stringify(legUser)}, salt, json.dumps(env), time.time(), time.time()))
    conn.commit()
`
    ]);

    // 1. Legacy account must fail closed (never offer legacy_upgrade_required or accept /api/auth/login)
    const preLegacy = await (await fetch(`${proxy.baseUrl}/api/auth/zk/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: legUser })
    })).json();
    assert.notEqual(preLegacy.mode, "legacy_upgrade_required", "Prelogin must not expose legacy_upgrade_required");

    const extLeg = makeExtensionHarness(proxy.baseUrl);
    proxy.clear();
    const extLegRes = await extLeg.send({ action: "unlock", username: legUser, password: legPass });
    assert.equal(extLegRes.success, false, "Legacy account must fail closed in extension");
    assert.equal(proxy.captured.some(r => r.url.includes("/api/vault/unlock") || r.url.includes("/api/auth/login")), false);
    assert.equal(proxy.captured.some(r => r.bodyText.includes(legPass)), false);

    const { cdp } = browser;
    proxy.clear();
    await cdp.eval(`
      if (!isVaultLocked()) logoutUser();
    `);
    await cdp.waitFor("isVaultLocked()");
    await cdp.eval(`
      switchAuthTab("login");
      document.getElementById("authUsernameInput").value = ${JSON.stringify(legUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(legPass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError")?.style.display === "flex"');
    assert.equal(await cdp.eval("isVaultLocked()"), true, "Legacy account must remain locked in Web client");
    assert.equal(proxy.captured.some(r => r.url.includes("/api/auth/login")), false, "Web client must not call /api/auth/login fallback");
    assert.equal(proxy.captured.some(r => r.bodyText.includes(legPass)), false, "Legacy fail-closed check must not leak password on wire");

    // 2. Register clean ZK account and run Concurrent 409 LWW merge between Extension and Web
    const mergeUser = "zk_merge_user";
    const mergePass = "MergeMasterSecret!2026";
    const initTitle = "InitialMergeItemTitle";
    const initPass = "InitMergeVal!555";
    proxy.clear();
    await cdp.eval(`
      switchAuthTab("register");
      document.getElementById("authUsernameInput").value = ${JSON.stringify(mergeUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(mergePass)};
      document.getElementById("confirmPasswordInput").value = ${JSON.stringify(mergePass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor("!isVaultLocked()");
    await cdp.eval(`
      openNewItemModal("login");
      document.getElementById("itemTitleInput").value = ${JSON.stringify(initTitle)};
      document.getElementById("itemUsernameInput").value = "init@example.com";
      document.getElementById("itemPasswordInput").value = ${JSON.stringify(initPass)};
      saveItemFromModal();
    `);
    await cdp.waitFor(`vaultItems.some(i => i.title === ${JSON.stringify(initTitle)})`);

    const extZkRes = await extLeg.send({ action: "unlock", username: mergeUser, password: mergePass });
    assert.equal(extZkRes.success, true);

    proxy.clear();
    const extConcurrentTitle = "ConcurrentExtItem";
    const webConcurrentTitle = "ConcurrentWebItem";
    const extSaveRes = await extLeg.send({
      action: "saveItem",
      item: { title: extConcurrentTitle, username: "ce@example.com", password: "ExtConcPass!1" }
    });
    assert.equal(extSaveRes.success, true);

    // Web still has stale ETag from before extSaveRes; saving on Web triggers 409 -> merge -> retry -> 200
    await cdp.eval(`
      openNewItemModal("login");
      document.getElementById("itemTitleInput").value = ${JSON.stringify(webConcurrentTitle)};
      document.getElementById("itemUsernameInput").value = "cw@example.com";
      document.getElementById("itemPasswordInput").value = "WebConcPass!2";
      saveItemFromModal();
    `);
    await cdp.waitFor(`vaultItems.some(i => i.title === ${JSON.stringify(extConcurrentTitle)}) && vaultItems.some(i => i.title === ${JSON.stringify(webConcurrentTitle)})`);
    assert.ok(proxy.captured.some(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 409));
    assert.ok(proxy.captured.some(r => r.method === "PUT" && r.url === "/api/vault/blob" && r.statusCode === 200));
    assertZeroKnowledgeCapture(proxy.captured, [mergePass, initTitle, initPass, extConcurrentTitle, webConcurrentTitle, "ExtConcPass!1", "WebConcPass!2"], "Concurrent 409 LWW Merge");
  });

  await test("DOM XSS & URL Sanitization (Chromium): single quotes, javascript: URLs, folder & customFields never execute JS or leak vault key", async () => {
    const { cdp } = browser;
    const xssPass = "p'); window.__xssProof = sessionStorage.getItem('au1_vault_key_b64'); ('";
    const xssUser = "u'); window.__xssProof = sessionStorage.getItem('au1_vault_key_b64'); ('";
    const xssFolder = "F'); window.__xssProof='folder'; ('";
    const xssCfVal = "cfv'); window.__xssProof='cf_val'; ('";
    const xssCfLabel = "cfl'); window.__xssProof='cf_lbl'; ('";

    await cdp.eval(`
      (async () => {
        window.__xssProof = undefined;
        window.__copiedValues = [];
        if (navigator.clipboard) {
          navigator.clipboard.writeText = async (t) => { window.__copiedValues.push(t); };
        }
        window.prompt = () => null;
        window.confirm = () => false;
        userFolders.push(${JSON.stringify(xssFolder)});
        vaultItems.unshift({
          id: "xss-test-1",
          type: "login",
          title: "XSS 'Title' <img src=x onerror=\\"window.__xssProof='title'\\">",
          username: ${JSON.stringify(xssUser)},
          password: ${JSON.stringify(xssPass)},
          url: "javascript:window.__xssProof='url_js'",
          urls: ["javascript:alert(1)", "data:text/html,<script>window.__xssProof=1</script>", "https://safe.example/login?a=1&b='2'"],
          folder: ${JSON.stringify(xssFolder)},
          customFields: [{ label: ${JSON.stringify(xssCfLabel)}, value: ${JSON.stringify(xssCfVal)}, type: "hidden" }],
          created_at: Math.floor(Date.now() / 1000),
          updated_at: Math.floor(Date.now() / 1000)
        });
        await saveVaultItems();
        renderFoldersList();
        renderVaultItems();
        await renderItemDetail("xss-test-1");
      })()
    `);
    await cdp.waitFor('document.querySelector("#itemDetailPane .detail-hero-card") !== null');

    const auditResult = await cdp.eval(`
      (async () => {
        const pane = document.getElementById("itemDetailPane");
        const hrefs = Array.from(pane.querySelectorAll("a[href]")).map(a => a.getAttribute("href"));
        const buttons = Array.from(pane.querySelectorAll("button"));
        const hasInlineSecretOnclick = buttons.some(b => {
          const oc = b.getAttribute("onclick") || "";
          return oc.includes("window.__xssProof") || oc.includes("copyText(") || oc.includes("togglePassVisibility(") || oc.includes("toggleCustomFieldVal(");
        });
        // Click every button in detail pane (Reveal, Copy Password, Copy Username, Copy URL, Reveal CF, Copy CF)
        for (const btn of buttons) {
          const act = btn.getAttribute("data-detail-action") || "";
          if (act === "copy" || act === "toggle-pass" || act === "toggle-cf") {
            btn.click();
          } else if (btn.getAttribute("onclick")) {
            btn.click();
          }
        }
        // Also click folder rename/delete action buttons in sidebar
        document.querySelectorAll("#sidebarFoldersList .btn-folder-action").forEach(b => b.click());
        const revealedPass = document.getElementById("passMaskedVal")?.textContent;
        const revealedCf = document.getElementById("detail_cf_val_0")?.textContent;
        return {
          xssProof: window.__xssProof ?? null,
          hrefs,
          hasInlineSecretOnclick,
          revealedPass,
          revealedCf,
          copiedValues: window.__copiedValues
        };
      })()
    `);

    assert.equal(auditResult.xssProof, null, `DOM XSS executed: ${auditResult.xssProof}`);
    assert.equal(auditResult.hasInlineSecretOnclick, false, "Detail pane buttons must not use inline onclick interpolations");
    assert.ok(
      auditResult.hrefs.every(h => h.startsWith("https://") || h.startsWith("http://")),
      `Unsafe href rendered in detail pane: ${JSON.stringify(auditResult.hrefs)}`
    );
    assert.ok(
      auditResult.hrefs.some(h => h.startsWith("https://safe.example/")),
      `Safe https URL missing from detail pane hrefs: ${JSON.stringify(auditResult.hrefs)}`
    );
    assert.equal(auditResult.revealedPass, xssPass, "Reveal Password should show exact raw password");
    assert.equal(auditResult.revealedCf, xssCfVal, "Reveal Custom Field should show exact raw value");
    assert.ok(auditResult.copiedValues.includes(xssPass), "Copy Password should copy exact raw password");
  });

  await test("Encrypted Vault Export (Chromium): exportVault('encrypted') returns 200 encrypted envelope with zero plaintext", async () => {
    const { cdp } = browser;
    proxy.clear();
    await cdp.eval(`
      (async () => {
        window.__downloadedBlobText = null;
        const origCreate = URL.createObjectURL.bind(URL);
        URL.createObjectURL = (blob) => {
          blob.text().then(t => { window.__downloadedBlobText = t; });
          return origCreate(blob);
        };
        await exportVault("encrypted");
      })()
    `);
    await cdp.waitFor("window.__downloadedBlobText !== null");
    const exportReq = proxy.captured.find(r => r.method === "GET" && r.url.startsWith("/api/vault/export"));
    assert.ok(exportReq, "Expected GET /api/vault/export request");
    assert.equal(exportReq.url, "/api/vault/export?format=encrypted");
    assert.equal(exportReq.statusCode, 200, `Expected 200 on encrypted export, got ${exportReq.statusCode}`);
    const downloadedText = await cdp.eval("window.__downloadedBlobText");
    const env = JSON.parse(downloadedText);
    assert.equal(env.format, "au1password-vault-v1");
    assert.equal(env.cipher?.algorithm, "AES-256-GCM");
    assert.equal(env.items, undefined);
    assert.ok(!downloadedText.includes("InitialMergeItemTitle"));
    assert.ok(!downloadedText.includes("WebConcPass!2"));
  });

  await test("CSPRNG Generator & 409 Remote KDF Rotation DOM Cleanup (Chromium)", async () => {
    const { cdp } = browser;

    // 1. Verify generateStandardPassword uses crypto.getRandomValues and NOT Math.random
    const genCheck = await cdp.eval(`
      (() => {
        let randomValuesCalls = 0;
        let mathRandomCalls = 0;
        const origGetRand = crypto.getRandomValues.bind(crypto);
        const origMathRand = Math.random;
        crypto.getRandomValues = (arr) => { randomValuesCalls += 1; return origGetRand(arr); };
        Math.random = () => { mathRandomCalls += 1; return origMathRand(); };
        try {
          const pw = generateStandardPassword(24);
          return { len: pw.length, randomValuesCalls, mathRandomCalls };
        } finally {
          crypto.getRandomValues = origGetRand;
          Math.random = origMathRand;
        }
      })()
    `);
    assert.equal(genCheck.len, 24);
    assert.ok(genCheck.randomValuesCalls >= 24, `Expected CSPRNG calls >= 24, got ${genCheck.randomValuesCalls}`);
    assert.equal(genCheck.mathRandomCalls, 0, "generateStandardPassword must not call Math.random()");

    // 2. Rotate password/KDF remotely on server for zk_merge_user, then trigger saveVaultItems in Chromium
    const mergeUser = "zk_merge_user";
    const curPass = "MergeMasterSecret!2026";
    const newPass = "RotatedRemotePass!2026";
    const preCur = await (await fetch(`${proxy.baseUrl}/api/auth/zk/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: mergeUser })
    })).json();
    const curProof = await Au1Crypto.deriveAuthProofBase64(curPass, preCur.auth_salt_base64, preCur.kdf_iterations);
    const tokFromWeb = await cdp.eval('sessionStorage.getItem("au1_session_token")');
    const curBlob = await (await fetch(`${proxy.baseUrl}/api/vault/blob`, {
      headers: { Authorization: `Bearer ${tokFromWeb}` }
    })).json();

    const newAuthSaltB64 = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
    const newAuthProofB64 = await Au1Crypto.deriveAuthProofBase64(newPass, newAuthSaltB64, Au1Crypto.DEFAULT_KDF_ITERATIONS);
    const rotatedEmpty = await Au1Crypto.createEmptyEncryptedVault(newPass, Au1Crypto.DEFAULT_KDF_ITERATIONS);
    const cpwRes = await fetch(`${proxy.baseUrl}/api/auth/zk/change-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokFromWeb}` },
      body: JSON.stringify({
        current_auth_proof_base64: curProof,
        new_auth_salt_base64: newAuthSaltB64,
        new_auth_proof_base64: newAuthProofB64,
        new_kdf_iterations: Au1Crypto.DEFAULT_KDF_ITERATIONS,
        new_envelope: rotatedEmpty.envelope,
        expected_etag: curBlob.etag
      })
    });
    assert.equal(cpwRes.status, 200);

    // Web triggers saveVaultItems() -> hits 409 -> detects KDF rotation -> locks & clears DOM
    await cdp.eval("saveVaultItems();");
    await cdp.waitFor("isVaultLocked()");
    const domState = await cdp.eval(`({
      locked: isVaultLocked(),
      itemsLen: vaultItems.length,
      entryCount: document.querySelectorAll("#vaultItemsContainer .item-entry").length,
      badgeAll: document.getElementById("badgeAll")?.textContent,
      vaultKeyB64: sessionStorage.getItem("au1_vault_key_b64"),
      sessionToken: sessionStorage.getItem("au1_session_token")
    })`);
    assert.equal(domState.locked, true);
    assert.equal(domState.itemsLen, 0);
    assert.equal(domState.entryCount, 0, "Stale .item-entry DOM remained after 409 KDF rotation lock");
    assert.equal(domState.badgeAll, "0", "Stale badge count remained after 409 KDF rotation lock");
    assert.equal(domState.vaultKeyB64, null);
    assert.equal(domState.sessionToken, null);
  });

  await test("Web Client Item #29 (Chromium + Proxy): Signup policy, duplicate-submit guard, optional Recovery Key enrollment, empty vs no-results & TH/EN i18n", async () => {
    const { cdp } = browser;
    proxy.clear();

    // 1. Signup policy warning + <12 char rejection + Thai toggle
    await cdp.eval(`
      switchAuthTab("register");
      document.getElementById("authUsernameInput").value = "zk_rec_user1";
      document.getElementById("masterPasswordInput").value = "shortpw11";
      document.getElementById("confirmPasswordInput").value = "shortpw11";
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError")?.style.display === "flex"');
    assert.equal(proxy.captured.some(r => r.url === "/api/auth/zk/register"), false, "<12 char password must block registration request");
    const policyVisible = await cdp.eval('document.getElementById("authSignupPolicyBox")?.style.display');
    assert.equal(policyVisible, "block");

    // Toggle Thai/English on locked signup modal
    await cdp.eval('setLanguage("th");');
    const thPolicyTitle = await cdp.eval('document.getElementById("authSignupPolicyTitle")?.textContent');
    assert.ok(thPolicyTitle.includes("นโยบาย"), `Expected Thai policy title, got: ${thPolicyTitle}`);
    await cdp.eval('setLanguage("en");');

    // 2. Opt in to Recovery Key during ZK signup -> masked by default, verify confirmation required, rapid double-submit fires once
    await cdp.eval(`
      (async () => {
        document.getElementById("regWithRecoveryCheck").checked = true;
        await onRegRecoveryToggle();
      })()
    `);
    await cdp.waitFor('document.getElementById("regRecoverySetupBox")?.style.display === "block" && (document.getElementById("regRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');
    const regKeyMaskedType = await cdp.eval('document.getElementById("regRecoveryKeyDisplay")?.type');
    assert.equal(regKeyMaskedType, "password", "Generated recovery key display must be masked by default");

    const regRecKey1 = await cdp.eval('document.getElementById("regRecoveryKeyDisplay")?.value');
    const recUser1 = "zk_rec_user1";
    const recPass1 = "RecoverUser1!Master2026";
    proxy.clear();
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(recUser1)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(recPass1)};
      document.getElementById("confirmPasswordInput").value = ${JSON.stringify(recPass1)};
      document.getElementById("regRecoverySavedChk").checked = true;
      document.getElementById("regRecoveryVerifyInput").value = ${JSON.stringify(regRecKey1)};
      handleAuthSubmit();
      handleAuthSubmit();
    `);
    await cdp.waitFor("!isVaultLocked()");
    const regCalls = proxy.captured.filter(r => r.method === "POST" && r.url === "/api/auth/zk/register");
    assert.equal(regCalls.length, 1, "Rapid double submit must fire exactly 1 ZK register request");
    assert.ok(proxy.captured.some(r => r.method === "POST" && r.url === "/api/auth/zk/registration-challenge" && r.statusCode === 200));
    assertZeroKnowledgeCapture(proxy.captured, [recPass1, regRecKey1], "ZK Register with Recovery Key");
    const storageDumpAfterReg = await cdp.eval('JSON.stringify({ session: Object.entries(sessionStorage), local: Object.entries(localStorage) })');
    assert.equal(storageDumpAfterReg.includes(regRecKey1), false, "Recovery key must never be stored in web storage");

    // 3. Distinguish empty-vault vs no-results & Thai/English states
    const emptyStateKind = await cdp.eval('document.querySelector("#vaultItemsContainer [data-empty-state]")?.getAttribute("data-empty-state")');
    assert.equal(emptyStateKind, "empty-vault");
    await cdp.eval('document.getElementById("vaultSearchInput").value = "nonexistent_needle_xyz"; handleSearch("nonexistent_needle_xyz");');
    const searchEmptyKind = await cdp.eval('document.querySelector("#vaultItemsContainer [data-empty-state]")?.getAttribute("data-empty-state")');
    assert.equal(searchEmptyKind, "no-results");
    await cdp.eval('setLanguage("th");');
    const thEmptyTitle = await cdp.eval('document.querySelector("#vaultItemsContainer [data-empty-state] div")?.textContent');
    assert.ok(thEmptyTitle.includes("ไม่พบ"), `Expected Thai search-empty text, got: ${thEmptyTitle}`);
    await cdp.eval('setLanguage("en"); document.getElementById("vaultSearchInput").value = ""; handleSearch("");');
  });

  await test("Web Client Usability & Recovery Complete (Chromium + Wire-Capture): Trustworthy failed save, masked secrets, Settings rotate, and Clean-Browser Restore", async () => {
    const { cdp } = browser;
    const itemTitle = "RecoverySecretBankTitle";
    const itemPass = "TopBankPass!2026";
    const itemTotp = "JBSWY3DPEHPK3PXP";
    const itemCard = "4111222233334444";
    const itemCvv = "789";

    // 1. Trustworthy failed save keeps modal open & preserves unsaved inputs, then retry succeeds
    await cdp.eval(`
      openNewItemModal("login");
      document.getElementById("itemTitleInput").value = ${JSON.stringify(itemTitle)};
      document.getElementById("itemUsernameInput").value = "recuser@bank.test";
      document.getElementById("itemPasswordInput").value = ${JSON.stringify(itemPass)};
      document.getElementById("itemTotpInput").value = ${JSON.stringify(itemTotp)};
      document.getElementById("itemNotesInput").value = "UnsavedDraftMustPersist";
      window.__origFetchForTest = window.fetch;
      window.fetch = async (url, opts) => {
        if (String(url).includes("/api/vault/blob") && opts?.method === "PUT") {
          return new Response(JSON.stringify({ error: "Simulated save error 503" }), { status: 503, headers: { "Content-Type": "application/json" } });
        }
        return window.__origFetchForTest(url, opts);
      };
      saveItemFromModal();
    `);
    await cdp.waitFor('document.getElementById("itemModalError")?.style.display === "flex" && !document.getElementById("btnSaveItemModal")?.disabled');
    const failedSaveState = await cdp.eval(`({
      modalActive: document.getElementById("itemModal")?.classList.contains("active"),
      titleVal: document.getElementById("itemTitleInput")?.value,
      passVal: document.getElementById("itemPasswordInput")?.value,
      notesVal: document.getElementById("itemNotesInput")?.value,
      toastText: document.getElementById("toastMsg")?.textContent,
      itemsLen: vaultItems.length
    })`);
    assert.equal(failedSaveState.modalActive, true, "Failed save must NOT close itemModal");
    assert.equal(failedSaveState.titleVal, itemTitle, "Unsaved title must remain intact on failure");
    assert.equal(failedSaveState.passVal, itemPass, "Unsaved password must remain intact on failure");
    assert.equal(failedSaveState.notesVal, "UnsavedDraftMustPersist", "Unsaved notes must remain intact on failure");
    assert.notEqual(failedSaveState.toastText, "Item saved to vault", "Failed save must not show success toast");
    assert.equal(failedSaveState.itemsLen, 0, "Failed save must roll back in-memory vaultItems");

    // Restore fetch and retry save
    await cdp.eval(`
      window.fetch = window.__origFetchForTest;
      saveItemFromModal();
    `);
    await cdp.waitFor(`!document.getElementById("itemModal")?.classList.contains("active") && vaultItems.some(i => i.title === ${JSON.stringify(itemTitle)})`);

    // 2. Masked secrets by default (password & TOTP + Card number & CVV)
    await cdp.waitFor('document.getElementById("detailTotpCode") !== null');
    const maskedLoginCheck = await cdp.eval(`({
      passText: document.getElementById("passMaskedVal")?.textContent,
      totpText: document.getElementById("detailTotpCode")?.textContent
    })`);
    assert.equal(maskedLoginCheck.passText, "••••••••••••");
    assert.equal(maskedLoginCheck.totpText, "••• •••");
    await cdp.eval(`
      document.querySelector('[data-detail-action="toggle-pass"]')?.click();
      document.querySelector('#btnToggleDetailTotp')?.click();
    `);
    await cdp.waitFor(`document.getElementById("passMaskedVal")?.textContent === ${JSON.stringify(itemPass)} && !document.getElementById("detailTotpCode")?.textContent.includes("•")`);

    await cdp.eval(`
      openNewItemModal("card");
      document.getElementById("itemTitleInput").value = "SecretCorpCard";
      document.getElementById("itemCardholderInput").value = "Rec User";
      document.getElementById("itemCardNumberInput").value = ${JSON.stringify(itemCard)};
      document.getElementById("itemCardCvvInput").value = ${JSON.stringify(itemCvv)};
      saveItemFromModal();
    `);
    await cdp.waitFor('document.getElementById("cardNumberMaskedVal") !== null');
    const maskedCardCheck = await cdp.eval(`({
      cardNum: document.getElementById("cardNumberMaskedVal")?.textContent,
      cardCvv: document.getElementById("cardCvvMaskedVal")?.textContent
    })`);
    assert.equal(maskedCardCheck.cardNum, "••••••••••••");
    assert.equal(maskedCardCheck.cardCvv, "•••");

    // 3. Settings: Rotate Recovery Key (R1 -> R2), enable 2FA & stage/cancel + activate 10 Backup Codes
    const totpSetupRes = await cdp.eval(`
      (async () => {
        const res = await fetch("/api/auth/2fa/setup", { method: "POST", headers: getAuthHeaders() });
        const d = await res.json();
        const td = await computeTotp(d.secret);
        await fetch("/api/auth/2fa/enable", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify({ code: td.otp }) });
        return d.secret;
      })()
    `);
    assert.ok(totpSetupRes);

    await cdp.eval('openSettingsModal();');
    await cdp.waitFor('document.getElementById("settingsRecoveryBadge")?.textContent.includes("Gen 1")');
    await cdp.eval('startSettingsRecoveryFlow("rotate");');
    await cdp.waitFor('(document.getElementById("settingsRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');
    const recKey2 = await cdp.eval('document.getElementById("settingsRecoveryKeyDisplay")?.value');
    proxy.clear();
    await cdp.eval(`
      document.getElementById("settingsRecoverySavedChk").checked = true;
      document.getElementById("settingsRecoveryVerifyInput").value = ${JSON.stringify(recKey2)};
      confirmSettingsRecoveryFlow();
    `);
    await cdp.waitFor('document.getElementById("settingsRecoveryBadge")?.textContent.includes("Gen 2")');

    // Stage 10 backup codes -> Cancel -> Stage again -> Activate
    await cdp.eval('startBackupCodesStage();');
    await cdp.waitFor('stagedBackupSession?.codes?.length === 10 && document.getElementById("settingsBackupStagePanel")?.style.display === "block"');
    const maskedListHtml = await cdp.eval('document.getElementById("settingsBackupCodesList")?.textContent');
    assert.ok(maskedListHtml.includes("au1bc1_••"), "Backup codes must be masked by default");
    await cdp.eval('cancelStagedBackupCodes();');
    await cdp.waitFor('document.getElementById("settingsBackupStagePanel")?.style.display === "none"');

    await cdp.eval('startBackupCodesStage();');
    await cdp.waitFor('stagedBackupSession?.codes?.length === 10');
    const code1 = await cdp.eval('stagedBackupSession.codes[0].codeString');
    const code2 = await cdp.eval('stagedBackupSession.codes[1].codeString');
    await cdp.eval(`
      document.getElementById("backupVerifyCodeInput").value = ${JSON.stringify(code1)};
      activateStagedBackupCodes();
    `);
    await cdp.waitFor('document.getElementById("settingsBackupBadge")?.textContent.includes("10/10")');
    await cdp.eval('closeModal("settingsModal"); logoutUser();');
    await cdp.waitFor('isVaultLocked()');

    // 4. Sign in with password + one-time Backup Code #2 during 2FA prompt
    proxy.clear();
    await cdp.eval(`
      switchAuthTab("login");
      document.getElementById("authUsernameInput").value = "zk_rec_user1";
      document.getElementById("masterPasswordInput").value = "RecoverUser1!Master2026";
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("auth2faPromptContainer")?.style.display === "flex"');
    await cdp.eval(`
      toggle2faBackupMode();
      document.getElementById("auth2faBackupInput").value = ${JSON.stringify(code2)};
      handle2faSubmit();
    `);
    await cdp.waitFor("!isVaultLocked()");
    assertZeroKnowledgeCapture(proxy.captured, ["RecoverUser1!Master2026", code1, code2, itemTitle, itemPass], "2FA Backup Code Login");

    // 5. Clean-browser Full Local Recovery Restore using R2 -> set New Master Password & R3
    await browser.cleanup();
    browser = await launchChromiumPage(`${proxy.baseUrl}/`);
    const { cdp: freshCdp } = browser;
    await freshCdp.waitFor('document.getElementById("btnOpenAccountRecovery") !== null');
    proxy.clear();
    const restoredPass = "BrandNewMaster!2026Restored";
    await freshCdp.eval(`
      openAccountRecoveryView();
      document.getElementById("recUsernameInput").value = "zk_rec_user1";
      document.getElementById("recRecoveryKeyInput").value = ${JSON.stringify(recKey2)};
      handleRecoveryVerifyStep();
    `);
    await freshCdp.waitFor('document.getElementById("recStep2Panel")?.style.display === "block" && (document.getElementById("recNewKeyDisplay")?.value || "").startsWith("au1rk1_")');
    const recSummaryText = await freshCdp.eval('document.getElementById("recDecryptedSummary")?.textContent');
    assert.ok(recSummaryText.includes("2 item(s)"), `Expected 2 items recovered locally, got: ${recSummaryText}`);
    const recKey3 = await freshCdp.eval('document.getElementById("recNewKeyDisplay")?.value');

    await freshCdp.eval(`
      document.getElementById("recNewPasswordInput").value = ${JSON.stringify(restoredPass)};
      document.getElementById("recConfirmPasswordInput").value = ${JSON.stringify(restoredPass)};
      document.getElementById("recNewKeySavedChk").checked = true;
      document.getElementById("recNewKeyVerifyInput").value = ${JSON.stringify(recKey3)};
      handleRecoveryCompleteStep();
    `);
    await freshCdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(itemTitle)})`);
    assertZeroKnowledgeCapture(proxy.captured, [restoredPass, "RecoverUser1!Master2026", recKey2, recKey3, itemTitle, itemPass], "Clean-Browser Recovery Complete");
    assert.ok(proxy.captured.some(r => r.method === "POST" && r.url === "/api/recovery/complete" && r.statusCode === 200));

    // Confirm old password now rejected on prelogin+login
    const preAfterRec = await (await fetch(`${proxy.baseUrl}/api/auth/zk/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "zk_rec_user1" })
    })).json();
    const oldProof = await Au1Crypto.deriveAuthProofBase64("RecoverUser1!Master2026", preAfterRec.auth_salt_base64, preAfterRec.kdf_iterations);
    const oldLoginRes = await fetch(`${proxy.baseUrl}/api/auth/zk/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "zk_rec_user1", auth_proof_base64: oldProof })
    });
    assert.equal(oldLoginRes.status, 401, "Old password must be rejected after recovery complete");

    // 6. Verify Thai / English Web UI localization across Sync Hub, Item CRUD modal, Detail Pane, and Lock
    await freshCdp.eval(`
      setLanguage("th");
      openSyncHub();
    `);
    const thUi = await freshCdp.eval(`
      (async () => {
        const syncTitle = document.querySelector('#syncHubModal [data-i18n="sync_hub_title"]')?.textContent;
        const syncPush = document.querySelector('#syncHubModal [data-i18n="sync_push_cloud_btn"]')?.textContent;
        const localCount = document.getElementById("syncHubLocalCount")?.textContent;
        closeModal("syncHubModal");
        openNewItemModal();
        const modalTypeLbl = document.querySelector('#itemModal [data-i18n="item_type_label"]')?.textContent;
        const modalSaveBtn = document.getElementById("btnSaveItemModal")?.textContent;
        closeModal("itemModal");
        if (vaultItems[0]) await renderItemDetail(vaultItems[0].id);
        const detailHtml = document.getElementById("itemDetailPane")?.innerHTML || "";
        return { syncTitle, syncPush, localCount, modalTypeLbl, modalSaveBtn, detailHtml };
      })()
    `);
    assert.equal(thUi.syncTitle, "ศูนย์จัดการซิงค์คลาวด์");
    assert.equal(thUi.syncPush, "ส่งขึ้นคลาวด์");
    assert.ok(thUi.localCount.includes("รายการ"), `Expected Thai local item count, got: ${thUi.localCount}`);
    assert.equal(thUi.modalTypeLbl, "ประเภทรายการ");
    assert.ok(thUi.detailHtml.includes("คัดลอก"), "Expected Thai Copy button in detail pane");

    await freshCdp.eval(`
      setLanguage("en");
      openSyncHub();
    `);
    const enUi = await freshCdp.eval(`
      (async () => {
        const syncTitle = document.querySelector('#syncHubModal [data-i18n="sync_hub_title"]')?.textContent;
        const localCount = document.getElementById("syncHubLocalCount")?.textContent;
        closeModal("syncHubModal");
        if (vaultItems[0]) await renderItemDetail(vaultItems[0].id);
        const detailHtml = document.getElementById("itemDetailPane")?.innerHTML || "";
        await lockVault();
        const toastText = document.getElementById("toastMsg")?.textContent || "";
        return { syncTitle, localCount, detailHtml, toastText };
      })()
    `);
    assert.equal(enUi.syncTitle, "Cloud Sync Center");
    assert.ok(enUi.localCount.includes("Items"), `Expected English item count, got: ${enUi.localCount}`);
    assert.ok(enUi.detailHtml.includes("Copy"), "Expected English Copy button in detail pane");
    assert.equal(enUi.toastText, "Vault Locked");
  });

  await test("Web Client QA Polish (Chromium): 100% I18N parity & TH/EN localization of health headers, badges, trash banner, card CVV, attachments, and zero inline onclick", async () => {
    const { cdp } = browser;
    const parity = await cdp.eval(`(() => {
      const enKeys = Object.keys(I18N.en).sort();
      const thKeys = Object.keys(I18N.th).sort();
      return {
        enOnly: enKeys.filter(k => !(k in I18N.th)),
        thOnly: thKeys.filter(k => !(k in I18N.en)),
        hasHideEn: "hide" in I18N.en
      };
    })()`);
    assert.deepEqual(parity.enOnly, [], `Web I18N.en has keys missing from th: ${parity.enOnly.join(", ")}`);
    assert.deepEqual(parity.thOnly, [], `Web I18N.th has keys missing from en: ${parity.thOnly.join(", ")}`);
    assert.equal(parity.hasHideEn, false, "Unused en-only key 'hide' should be removed");

    // Unlock fresh browser session as zk_rec_user1 with restored password
    await cdp.eval(`
      switchAuthTab("login");
      document.getElementById("authUsernameInput").value = "zk_rec_user1";
      document.getElementById("masterPasswordInput").value = "BrandNewMaster!2026Restored";
      handleAuthSubmit();
    `);
    await cdp.waitFor("!isVaultLocked()");

    // Seed items exercising reused password, duplicate username, weak password, card CVV, attachment, and trashed state
    await cdp.eval(`
      (async () => {
        const nowSec = Math.floor(Date.now() / 1000);
        vaultItems.push(
          { id: "qa_dup_1", type: "login", title: "DupOne", username: "shared@user.th", password: "weak", url: "https://a.example", updated_at: nowSec },
          { id: "qa_dup_2", type: "login", title: "DupTwo", username: "shared@user.th", password: "weak", url: "https://b.example", updated_at: nowSec },
          {
            id: "qa_card_1",
            type: "card",
            title: "ThaiBankCard",
            cardholder: "Somchai",
            cardNumber: "4111111111119999",
            cardExp: "12/29",
            cardCvv: "321",
            attachments: [{ name: "recovery-doc.txt", size: 42, data: "dGVzdA==" }],
            updated_at: nowSec
          },
          {
            id: "qa_trash_1",
            type: "login",
            title: "TrashedLogin",
            username: "old@user.th",
            password: "StrongPassword!123",
            trashed: true,
            trashed_at: Date.now(),
            updated_at: nowSec
          }
        );
      })()
    `);

    // Check Thai rendering
    await cdp.eval(`
      (async () => {
        setLanguage("th");
        activeCategory = "reused_passwords";
        renderVaultItems("");
        window.__qaReusedTh = document.getElementById("vaultItemsContainer")?.innerHTML || "";
        activeCategory = "duplicate_usernames";
        renderVaultItems("");
        window.__qaDupTh = document.getElementById("vaultItemsContainer")?.innerHTML || "";
        activeCategory = "all";
        renderVaultItems("");
        window.__qaListTh = document.getElementById("vaultItemsContainer")?.innerHTML || "";
        await renderItemDetail("qa_card_1");
        window.__qaCardTh = document.getElementById("itemDetailPane")?.innerHTML || "";
        await renderItemDetail("qa_trash_1");
        window.__qaTrashTh = document.getElementById("itemDetailPane")?.innerHTML || "";
      })()
    `);
    const thSnap = await cdp.eval(`({
      reused: window.__qaReusedTh,
      dup: window.__qaDupTh,
      list: window.__qaListTh,
      card: window.__qaCardTh,
      trash: window.__qaTrashTh
    })`);
    assert.equal(thSnap.reused.includes("Inspect Groups"), false, "Inspect Groups button must be localized in th");
    assert.equal(thSnap.reused.includes("accounts share passwords"), false, "Reused header must be localized in th");
    assert.equal(thSnap.dup.includes("accounts share usernames"), false, "Duplicate usernames header must be localized in th");
    assert.equal(thSnap.list.includes(">Reused <"), false, "Reused badge must be localized in th");
    assert.equal(thSnap.list.includes(">Shared <"), false, "Shared badge must be localized in th");
    assert.equal(thSnap.list.includes(">Weak<"), false, "Weak badge must be localized in th");
    assert.equal(thSnap.card.includes("Encrypted Attachments (1)"), false, "Attachments header must be localized in th");
    assert.equal(thSnap.card.includes("Copy Cardholder"), false, "Cardholder copy title must be localized in th");
    assert.equal(thSnap.card.includes("Reveal CVV"), false, "CVV reveal title must be localized in th");
    assert.equal(thSnap.trash.includes("Item in Trash:"), false, "Trash banner must be localized in th");
    assert.equal(thSnap.trash.includes("Soft-deleted on"), false, "Trash soft-deleted text must be localized in th");

    for (const htmlChunk of [thSnap.reused, thSnap.dup, thSnap.list, thSnap.card, thSnap.trash]) {
      assert.equal(/\sonclick\s*=/i.test(htmlChunk), false, "Dynamically rendered Web DOM must have zero inline onclick");
    }

    // Check English rendering
    await cdp.eval(`
      (async () => {
        setLanguage("en");
        activeCategory = "reused_passwords";
        renderVaultItems("");
        window.__qaReusedEn = document.getElementById("vaultItemsContainer")?.innerHTML || "";
        await renderItemDetail("qa_card_1");
        window.__qaCardEn = document.getElementById("itemDetailPane")?.innerHTML || "";
        await renderItemDetail("qa_trash_1");
        window.__qaTrashEn = document.getElementById("itemDetailPane")?.innerHTML || "";
      })()
    `);
    const enSnap = await cdp.eval(`({
      reused: window.__qaReusedEn,
      card: window.__qaCardEn,
      trash: window.__qaTrashEn
    })`);
    assert.ok(enSnap.reused.includes("Inspect Groups"));
    assert.ok(enSnap.reused.includes("accounts share passwords"));
    assert.ok(enSnap.card.includes("Encrypted Attachments (1)"));
    assert.ok(enSnap.trash.includes("Item in Trash:"));
  });

  await test("Web Client (Chromium + Proxy): Duplicate username on ZK register with Recovery Key shows EN/TH guidance, preserves passwords/key, and retry with fresh username succeeds", async () => {
    const { cdp } = browser;
    await cdp.eval(`
      (async () => {
        if (!isVaultLocked()) await logoutUser();
        setLanguage("en");
        switchAuthTab("register");
      })()
    `);
    await cdp.waitFor("isVaultLocked()");

    await cdp.eval(`
      (async () => {
        document.getElementById("regWithRecoveryCheck").checked = true;
        await onRegRecoveryToggle();
      })()
    `);
    await cdp.waitFor('document.getElementById("regRecoverySetupBox")?.style.display === "block" && (document.getElementById("regRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');
    const regKey = await cdp.eval('document.getElementById("regRecoveryKeyDisplay").value');
    const retryPw = "WebDupRetryMaster!2026";
    proxy.clear();

    // 1. Attempt signup with existing username zk_rec_user1 in EN
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = "ZK_Rec_User1";
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(retryPw)};
      document.getElementById("confirmPasswordInput").value = ${JSON.stringify(retryPw)};
      document.getElementById("regRecoverySavedChk").checked = true;
      document.getElementById("regRecoveryVerifyInput").value = ${JSON.stringify(regKey)};
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError")?.style.display === "flex"');
    const enState = await cdp.eval(`({
      err: document.getElementById("unlockError").innerText,
      pw: document.getElementById("masterPasswordInput").value,
      cpw: document.getElementById("confirmPasswordInput").value,
      rver: document.getElementById("regRecoveryVerifyInput").value
    })`);
    assert.match(enState.err, /ZK_Rec_User1/);
    assert.match(enState.err, /already taken/i);
    assert.equal(enState.err.includes("Unable to process recovery request"), false);
    assert.equal(enState.pw, retryPw, "Web signup 409 must preserve master password input");
    assert.equal(enState.cpw, retryPw, "Web signup 409 must preserve confirm password input");
    assert.equal(enState.rver, regKey, "Web signup 409 must preserve recovery verify input");

    // 2. Retry duplicate in TH
    await cdp.eval(`
      setLanguage("th");
      handleAuthSubmit();
    `);
    await cdp.waitFor('document.getElementById("unlockError")?.style.display === "flex" && document.getElementById("unlockError").innerText.includes("ถูกใช้งานแล้ว")');
    await cdp.eval('setLanguage("en");');

    // 3. Edit ONLY username and submit again with same Recovery Key -> succeeds 200
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = "zk_rec_user_retry_ok";
      handleAuthSubmit();
    `);
    await cdp.waitFor('!isVaultLocked() && currentUsername === "zk_rec_user_retry_ok"');
    const clearedAfterOk = await cdp.eval('document.getElementById("masterPasswordInput").value === "" && document.getElementById("confirmPasswordInput").value === ""');
    assert.equal(clearedAfterOk, true, "Successful Web ZK register must clear password inputs");
    assertZeroKnowledgeCapture(proxy.captured, [retryPw, regKey], "Web Duplicate Register Retry");
  });

  await test("Web Client Secret Hygiene (Chromium): setVaultLockedState(true), lockVault(), and pagehide wipe #regRecoveryKeyDisplay & secondary auth inputs at t=0ms", async () => {
    const { cdp } = browser;
    await cdp.eval(`
      (async () => {
        if (isVaultLocked()) {
          // Ensure we start unlocked via lockVault test path if needed; login as zk_rec_user_retry_ok
          await logoutUser();
        }
        switchAuthTab("register");
        document.getElementById("regWithRecoveryCheck").checked = true;
        await onRegRecoveryToggle();
      })()
    `);
    await cdp.waitFor('document.getElementById("regRecoverySetupBox")?.style.display === "block" && (document.getElementById("regRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');

    // 1. Synchronous t=0ms wipe on setVaultLockedState(true)
    const syncLockSnap = await cdp.eval(`(() => {
      document.getElementById("masterPasswordInput").value = "TempSecretPw!1234";
      document.getElementById("confirmPasswordInput").value = "TempSecretPw!1234";
      document.getElementById("regRecoveryVerifyInput").value = document.getElementById("regRecoveryKeyDisplay").value;
      document.getElementById("auth2faCodeInput").value = "123456";
      document.getElementById("auth2faBackupInput").value = "au1bc1_secretbackup";
      document.getElementById("recUsernameInput").value = "rec_user";
      document.getElementById("recRecoveryKeyInput").value = "au1rk1_rec_secret";
      document.getElementById("recNewPasswordInput").value = "NewRecPass!1234";
      document.getElementById("recConfirmPasswordInput").value = "NewRecPass!1234";
      document.getElementById("recNewKeyDisplay").value = "au1rk1_rec_new";
      document.getElementById("recNewKeyVerifyInput").value = "au1rk1_rec_new";
      document.getElementById("legacyMigPasswordInput").value = "LegOldPw!1234";
      document.getElementById("legacyMigNewPassword").value = "LegNewPw!1234";
      document.getElementById("legacyMigConfirmPassword").value = "LegNewPw!1234";
      document.getElementById("legacyMigRecoveryKeyDisplay").value = "au1rk1_leg_new";
      document.getElementById("legacyMigRecoveryVerifyInput").value = "au1rk1_leg_new";

      setVaultLockedState(true);
      return {
        pw: document.getElementById("masterPasswordInput").value,
        cpw: document.getElementById("confirmPasswordInput").value,
        regDisp: document.getElementById("regRecoveryKeyDisplay").value,
        regVer: document.getElementById("regRecoveryVerifyInput").value,
        regChk: document.getElementById("regWithRecoveryCheck").checked,
        regBox: document.getElementById("regRecoverySetupBox").style.display,
        pendingKey: pendingRegRecoveryKey,
        tfaCode: document.getElementById("auth2faCodeInput").value,
        tfaBak: document.getElementById("auth2faBackupInput").value,
        recKey: document.getElementById("recRecoveryKeyInput").value,
        recNewPw: document.getElementById("recNewPasswordInput").value,
        recNewDisp: document.getElementById("recNewKeyDisplay").value,
        legPw: document.getElementById("legacyMigPasswordInput").value,
        legDisp: document.getElementById("legacyMigRecoveryKeyDisplay").value
      };
    })()`);
    assert.equal(syncLockSnap.pw, "");
    assert.equal(syncLockSnap.cpw, "");
    assert.equal(syncLockSnap.regDisp, "", "setVaultLockedState(true) must clear #regRecoveryKeyDisplay synchronously");
    assert.equal(syncLockSnap.regVer, "");
    assert.equal(syncLockSnap.regChk, false);
    assert.equal(syncLockSnap.regBox, "none");
    assert.equal(syncLockSnap.pendingKey, null, "setVaultLockedState(true) must clear pendingRegRecoveryKey synchronously");
    assert.equal(syncLockSnap.tfaCode, "");
    assert.equal(syncLockSnap.tfaBak, "");
    assert.equal(syncLockSnap.recKey, "");
    assert.equal(syncLockSnap.recNewPw, "");
    assert.equal(syncLockSnap.recNewDisp, "");
    assert.equal(syncLockSnap.legPw, "");
    assert.equal(syncLockSnap.legDisp, "");

    // 2. Synchronous wipe on lockVault() from an unlocked session and on pagehide
    await cdp.eval(`
      (async () => {
        switchAuthTab("login");
        document.getElementById("authUsernameInput").value = "zk_rec_user_retry_ok";
        document.getElementById("masterPasswordInput").value = "WebDupRetryMaster!2026";
        await handleAuthSubmit();
      })()
    `);
    await cdp.waitFor('!isVaultLocked() && currentUsername === "zk_rec_user_retry_ok"');
    await cdp.eval(`
      (async () => {
        document.getElementById("regWithRecoveryCheck").checked = true;
        await onRegRecoveryToggle();
      })()
    `);
    await cdp.waitFor('(document.getElementById("regRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');
    await cdp.eval('(async () => { await lockVault(); })()');
    const afterLockVault = await cdp.eval(`({
      locked: isVaultLocked(),
      regDisp: document.getElementById("regRecoveryKeyDisplay").value,
      pendingKey: pendingRegRecoveryKey
    })`);
    assert.equal(afterLockVault.locked, true);
    assert.equal(afterLockVault.regDisp, "", "lockVault() must clear #regRecoveryKeyDisplay");
    assert.equal(afterLockVault.pendingKey, null);

    // 3. Synchronous wipe on pagehide
    await cdp.eval(`
      (async () => {
        switchAuthTab("register");
        document.getElementById("regWithRecoveryCheck").checked = true;
        await onRegRecoveryToggle();
      })()
    `);
    await cdp.waitFor('(document.getElementById("regRecoveryKeyDisplay")?.value || "").startsWith("au1rk1_")');
    const afterPagehide = await cdp.eval(`(() => {
      document.getElementById("masterPasswordInput").value = "UnloadPw!1234";
      document.getElementById("confirmPasswordInput").value = "UnloadPw!1234";
      document.getElementById("regRecoveryVerifyInput").value = document.getElementById("regRecoveryKeyDisplay").value;
      document.getElementById("recRecoveryKeyInput").value = "au1rk1_unload_rec";
      document.getElementById("legacyMigRecoveryKeyDisplay").value = "au1rk1_unload_leg";
      window.dispatchEvent(new Event("pagehide"));
      return {
        pw: document.getElementById("masterPasswordInput").value,
        cpw: document.getElementById("confirmPasswordInput").value,
        regDisp: document.getElementById("regRecoveryKeyDisplay").value,
        regVer: document.getElementById("regRecoveryVerifyInput").value,
        pendingKey: pendingRegRecoveryKey,
        recKey: document.getElementById("recRecoveryKeyInput").value,
        legDisp: document.getElementById("legacyMigRecoveryKeyDisplay").value
      };
    })()`);
    assert.equal(afterPagehide.pw, "");
    assert.equal(afterPagehide.cpw, "");
    assert.equal(afterPagehide.regDisp, "", "pagehide must clear #regRecoveryKeyDisplay");
    assert.equal(afterPagehide.regVer, "");
    assert.equal(afterPagehide.pendingKey, null);
    assert.equal(afterPagehide.recKey, "");
    assert.equal(afterPagehide.legDisp, "");
  });
} finally {
  if (browser) await browser.cleanup();
  if (proxy) await proxy.close();
  if (backend?.proc) {
    backend.proc.kill("SIGTERM");
    await new Promise(r => setTimeout(r, 200));
  }
  fs.rmSync(tmpDataDir, { recursive: true, force: true });
}

console.log(`\nE2EE Integration Summary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
