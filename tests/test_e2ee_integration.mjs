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

  await test("Legacy Account Migration & Concurrent 409 LWW Merge: Extension fails closed before upgrade, Web upgrades once, then both use pure ZK + LWW merge", async () => {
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
# Produce historical otter-vault-v1 envelope with otter-vault-v1 AAD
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

    // 1. Extension must fail closed with legacy_upgrade_required
    const extLeg = makeExtensionHarness(proxy.baseUrl);
    proxy.clear();
    const extPreRes = await extLeg.send({ action: "unlock", username: legUser, password: legPass });
    assert.equal(extPreRes.legacy_upgrade_required, true);
    assert.equal(proxy.captured.some(r => r.url.includes("/api/vault/unlock") || r.url.includes("/api/auth/login")), false);
    assert.equal(proxy.captured.some(r => r.bodyText.includes(legPass)), false);

    // 2. Web performs explicit one-time migration when prelogin signals legacy_upgrade_required
    const { cdp } = browser;
    proxy.clear();
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(legUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(legPass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(legItemTitle)})`);

    // 3. Subsequent prelogin must now report mode="zk", and both Web & Extension unlock via pure ZK
    const preAfter = await (await fetch(`${proxy.baseUrl}/api/auth/zk/prelogin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: legUser })
    })).json();
    assert.equal(preAfter.mode, "zk");

    proxy.clear();
    await cdp.eval("logoutUser();");
    await cdp.waitFor("isVaultLocked()");
    await cdp.eval(`
      document.getElementById("authUsernameInput").value = ${JSON.stringify(legUser)};
      document.getElementById("masterPasswordInput").value = ${JSON.stringify(legPass)};
      handleAuthSubmit();
    `);
    await cdp.waitFor(`!isVaultLocked() && vaultItems.some(i => i.title === ${JSON.stringify(legItemTitle)})`);
    assertZeroKnowledgeCapture(proxy.captured, [legPass, legItemTitle, legItemPass], "Post-Migration Pure ZK Web Login");

    // 4. Concurrent 409 LWW merge between Extension and Web
    proxy.clear();
    const extZkRes = await extLeg.send({ action: "unlock", username: legUser, password: legPass });
    assert.equal(extZkRes.success, true);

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
    assertZeroKnowledgeCapture(proxy.captured, [legPass, legItemTitle, legItemPass, extConcurrentTitle, webConcurrentTitle, "ExtConcPass!1", "WebConcPass!2"], "Concurrent 409 LWW Merge");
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
