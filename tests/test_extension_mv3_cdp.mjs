#!/usr/bin/env node
/**
 * Real Headless Chromium MV3 CDP End-to-End QA Suite (Item #35)
 *
 * Exercises the real unpacked Chrome extension (MV3 service worker + popup + content script)
 * inside Headless Chromium against real isolated app/server.py instances, a wire-capture proxy,
 * a mock non-ZK (404) server, and real HTTP redirect / SPA test pages:
 *   1. Single-user local unlock via POST /api/auth/zk/local-session (with real MV3 SW GET Origin=null)
 *   2. Multi-user ZK Register, Unlock, 2FA + 404 Non-ZK fail-closed & non-enumerating legacy link
 *   3. Traditional POST /login -> 302 /dashboard Save Banner & POST /login -> 200 Error Suppression
 *   4. SPA "Continue" button login: 401 Suppression, DOM Swap Save & "Never" origin suppression
 *   5. Locked Dropdown "Sign in / Unlock Au1Password" -> Popup Unlock -> Live Dropdown Refresh & Autofill
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const extDir = path.join(repoRoot, "extension");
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

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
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
    ALLOWED_HOSTS: "*",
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
      await sleep(100);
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
    clear() { captured.length = 0; },
    close() { return new Promise(resolve => server.close(resolve)); }
  };
}

async function startMock404NonZkServer() {
  const captured = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8");
      captured.push({ method: req.method, url: req.url, headers: { ...req.headers }, bodyText });
      const origin = req.headers.origin;
      const cors = origin ? {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Vault-Token",
        "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS"
      } : {};
      if (req.method === "OPTIONS") {
        res.writeHead(204, cors);
        res.end();
        return;
      }
      if (req.url === "/api/vault/status") {
        res.writeHead(200, { "Content-Type": "application/json", ...cors });
        res.end(JSON.stringify({ exists: true, user_count: 2, unlocked: false }));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json", ...cors });
      res.end(JSON.stringify({ error: "Not found" }));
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
    close() { return new Promise(resolve => server.close(resolve)); }
  };
}

async function startTestLoginSite() {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8");
      const urlPath = (req.url || "/").split("?")[0];

      if (urlPath === "/login" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><title>Test Login</title></head>
<body>
  <h1>Traditional Login</h1>
  <form id="loginForm" method="POST" action="/login">
    <input id="u" name="username" type="text" autocomplete="username" placeholder="Username" />
    <input id="p" name="password" type="password" autocomplete="current-password" placeholder="Password" />
    <button id="btnLoginSubmit" type="submit">Log in</button>
  </form>
</body></html>`);
        return;
      }

      if (urlPath === "/login" && req.method === "POST") {
        const params = new URLSearchParams(bodyText);
        const password = params.get("password") || "";
        if (password === "ValidPass!302") {
          res.writeHead(302, { Location: "/dashboard" });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><title>Login Error</title></head>
<body>
  <h1>Traditional Login</h1>
  <div id="loginErr" role="alert" class="error">Invalid username or password</div>
  <form id="loginForm" method="POST" action="/login">
    <input id="u" name="username" type="text" autocomplete="username" />
    <input id="p" name="password" type="password" autocomplete="current-password" />
    <button id="btnLoginSubmit" type="submit">Log in</button>
  </form>
</body></html>`);
        return;
      }

      if (urlPath === "/dashboard") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><title>Dashboard</title></head>
<body><h1>Welcome Dashboard</h1><p id="dashStatus">Signed in cleanly</p></body></html>`);
        return;
      }

      if (urlPath === "/spa" || urlPath === "/spa/home") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><title>SPA Login</title></head>
<body>
  <div id="app">
    <h1>SPA Sign In</h1>
    <div id="spaErr" role="alert" class="error" style="display:none;"></div>
    <input id="spaUser" type="email" autocomplete="username" placeholder="Email" />
    <div style="display:flex; gap:6px; align-items:center;">
      <input id="spaPass" type="password" autocomplete="current-password" placeholder="Password" />
      <button id="btnTogglePw" type="button" aria-label="Show password">Eye</button>
    </div>
    <button id="btnContinue" type="button">Continue</button>
  </div>
  <script>
    document.getElementById("btnTogglePw").addEventListener("click", () => {
      const p = document.getElementById("spaPass");
      p.type = p.type === "password" ? "text" : "password";
    });
    document.getElementById("btnContinue").addEventListener("click", async () => {
      const u = document.getElementById("spaUser").value;
      const p = document.getElementById("spaPass").value;
      const r = await fetch("/api/spa-login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: u, password: p })
      });
      if (!r.ok) {
        const err = document.getElementById("spaErr");
        err.textContent = "Invalid email or password";
        err.style.display = "block";
        return;
      }
      history.pushState({}, "", "/spa/home");
      document.getElementById("app").innerHTML = "<h2 id='spaHomeHeading'>SPA Home</h2><p>Welcome " + u + "</p>";
    });
  </script>
</body></html>`);
        return;
      }

      if (urlPath === "/api/spa-login" && req.method === "POST") {
        let data = {};
        try { data = JSON.parse(bodyText || "{}"); } catch {}
        if (data.password === "SpaSecret!2026" || data.password === "NeverSecret!2026") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid credentials" }));
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    });
  });

  await new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  return {
    port,
    close() { return new Promise(resolve => server.close(resolve)); }
  };
}

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.exceptions = [];
    this.consoleErrors = [];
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
      } else if (msg.method === "Runtime.exceptionThrown") {
        this.exceptions.push(msg.params?.exceptionDetails?.text || "Runtime exception");
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        this.consoleErrors.push(msg.params.args?.map(a => a.value ?? a.description).join(" ") || "console.error");
      }
    });
    this.ws.addEventListener("close", () => {
      for (const [, entry] of this.pending) {
        entry.reject(new Error("CDP target closed"));
      }
      this.pending.clear();
    });
    this.ws.addEventListener("error", () => {
      for (const [, entry] of this.pending) {
        entry.reject(new Error("CDP socket error"));
      }
      this.pending.clear();
    });
  }

  send(method, params = {}) {
    if (!this.ws || this.ws.readyState !== 1) {
      return Promise.reject(new Error("CDP target closed"));
    }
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
      await sleep(75);
    }
    throw lastErr || new Error(`Timed out waiting for: ${predicateExpr}`);
  }

  async navigate(url) {
    await this.eval(`window.__au1NavNonce = (window.__au1NavNonce || 0) + 1;`);
    await this.send("Page.navigate", { url });
    await this.waitFor('!window.__au1NavNonce && document.readyState === "complete"');
  }

  async clickSelector(selector) {
    try {
      await this.waitFor(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        if (!el) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      })()`);
    } catch (err) {
      const diag = await this.eval(`(() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        const sw = document.getElementById("lockedServerSwitchBox");
        return JSON.stringify({
          exists: !!el,
          rect: el ? el.getBoundingClientRect() : null,
          vaultLocked: document.body.classList.contains("vault-locked"),
          switchDisplay: sw ? sw.style.display : null,
          unlockErr: document.getElementById("popupUnlockError")?.textContent || ""
        });
      })()`).catch(() => "");
      throw new Error(`${err.message} [selector=${selector} diag=${diag}]`);
    }
    const box = await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      el.scrollIntoView({ block: "center", inline: "center" });
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y });
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 1 });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 1 });
  }

  async typeIntoSelector(selector, text) {
    await this.clickSelector(selector);
    await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      el.focus();
      el.value = "";
      el.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
    await this.send("Input.insertText", { text });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function launchChromiumWithExtension() {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_mv3_cdp_"));
  const proc = spawn(
    "chromium",
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--remote-debugging-port=0",
      "--enable-unsafe-extension-debugging",
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      `--user-data-dir=${userDataDir}`,
      "about:blank"
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let stderr = "";
  const wsBrowserUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Chromium launch timeout: ${stderr}`)), 15000);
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
  let extId = null;
  let swTarget = null;
  let pageTarget = null;

  for (let i = 0; i < 60; i += 1) {
    const targets = await (await fetch(`${debugOrigin}/json/list`)).json();
    if (!pageTarget) {
      pageTarget = targets.find(t => t.type === "page" && t.webSocketDebuggerUrl);
    }
    const swCandidates = targets.filter(t => t.type === "service_worker" && /^chrome-extension:\/\/[a-z]{32}\/background\.js$/.test(t.url));
    for (const cand of swCandidates) {
      const m = cand.url.match(/^chrome-extension:\/\/([a-z]{32})\//);
      if (!m) continue;
      const probe = new CDPClient(cand.webSocketDebuggerUrl);
      await probe.connect();
      try {
        const name = await probe.eval("chrome.runtime.getManifest()?.name");
        if (String(name || "").includes("Au1Password")) {
          extId = m[1];
          swTarget = cand;
          await probe.send("Runtime.enable");
          return {
            extId,
            debugOrigin,
            swCdp: probe,
            pageTarget,
            async listTargets() {
              return await (await fetch(`${debugOrigin}/json/list`)).json();
            },
            async openTab(url) {
              const res = await fetch(`${debugOrigin}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
              const target = await res.json();
              const cdp = new CDPClient(target.webSocketDebuggerUrl);
              await cdp.connect();
              await cdp.send("Page.enable");
              await cdp.send("Runtime.enable");
              return { target, cdp };
            },
            async connectTarget(target) {
              const cdp = new CDPClient(target.webSocketDebuggerUrl);
              await cdp.connect();
              await cdp.send("Page.enable");
              await cdp.send("Runtime.enable");
              return cdp;
            },
            async cleanup() {
              probe.close();
              proc.kill("SIGKILL");
              await sleep(150);
              fs.rmSync(userDataDir, { recursive: true, force: true });
            }
          };
        }
      } catch {}
      probe.close();
    }
    await sleep(150);
  }

  proc.kill("SIGKILL");
  fs.rmSync(userDataDir, { recursive: true, force: true });
  throw new Error("Could not locate Au1Password MV3 service worker target");
}

function totpNow(secret) {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = "";
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  for (const ch of clean) {
    bits += alpha.indexOf(ch).toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = crypto.createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
  const offset = digest[19] & 0x0f;
  const val =
    (((digest[offset] & 0x7f) << 24) |
      ((digest[offset + 1] & 0xff) << 16) |
      ((digest[offset + 2] & 0xff) << 8) |
      (digest[offset + 3] & 0xff)) %
    1000000;
  return String(val).padStart(6, "0");
}

function assertZeroLeaks(captured, forbiddenStrings, context) {
  for (const req of captured) {
    const haystack = `${req.url}\n${JSON.stringify(req.headers)}\n${req.bodyText || ""}`;
    for (const secret of forbiddenStrings) {
      assert.equal(haystack.includes(secret), false, `${context}: secret "${secret.slice(0, 8)}..." leaked in ${req.method} ${req.url}`);
    }
  }
}

async function main() {
  console.log("\n=== Real Chromium MV3 CDP End-to-End QA Suite (Item #35) ===");

  const browser = await launchChromiumWithExtension();
  const suDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_cdp_su_"));
  const muDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_cdp_mu_"));
  let suSrv = null;
  let suProxy = null;
  let muSrv = null;
  let muProxy = null;
  let mock404 = null;
  let siteSrv = null;
  let popupCdp = null;
  let pageCdp = null;

  try {
    // --------------------------------------------------------------------------
    // Scenario 1: Single-User Local Unlock via POST /api/auth/zk/local-session
    // --------------------------------------------------------------------------
    await test("CDP Scenario 1: Real Chromium MV3 single-user local unlock via local-session & locked server switcher", async () => {
      suSrv = await startBackendServer(suDir);
      suProxy = await startCaptureProxy("127.0.0.1", suSrv.port);

      const suPass = "LocalSingleUser!2026";
      const suSalt = Au1Crypto.randomBytes(32);
      const { key: suKey } = await Au1Crypto.deriveVaultKeyWithRaw(suPass, suSalt, 100000);
      const suEnv = await Au1Crypto.encryptVaultEnvelope(
        {
          version: 1,
          items: [{ id: "su_1", title: "SingleUserSentinel", url: "https://local.sentinel", username: "local_me", password: "SuItemSecret!1" }],
          folders: ["Personal"],
          created_at: Math.floor(Date.now() / 1000),
          updated_at: Math.floor(Date.now() / 1000)
        },
        suKey,
        { algorithm: "PBKDF2-HMAC-SHA256", salt_base64: Au1Crypto.bytesToBase64(suSalt), iterations: 100000 }
      );
      const seedPut = await fetch(`${suSrv.baseUrl}/api/vault/blob`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Origin: `chrome-extension://${browser.extId}` },
        body: JSON.stringify({ envelope: suEnv })
      });
      assert.equal(seedPut.status, 200);

      // Verify unauthenticated GET /api/vault/blob without Origin & without Bearer still returns 401
      const unauthGet = await fetch(`${suProxy.baseUrl}/api/vault/blob`);
      assert.equal(unauthGet.status, 401);

      const opened = await browser.openTab(`chrome-extension://${browser.extId}/popup/popup.html`);
      popupCdp = opened.cdp;
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');

      // Use inline locked server switcher while vault-locked
      await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
      await popupCdp.clickSelector("#btnLockedPresetLocal");
      await popupCdp.waitFor('document.getElementById("currentServerLabel").textContent === "http://127.0.0.1:8765"');
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "none"');

      // Re-open switcher and point to isolated single-user server proxy
      await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
      await popupCdp.typeIntoSelector("#lockedServerUrlInput", suProxy.baseUrl);
      await popupCdp.clickSelector("#btnLockedSaveServerUrl");
      await popupCdp.waitFor('document.getElementById("currentServerLabel").textContent === ' + JSON.stringify(suProxy.baseUrl));
      await popupCdp.waitFor('document.getElementById("usernameInputWrapper").style.display === "none"');

      suProxy.clear();
      await popupCdp.typeIntoSelector("#popupMasterPass", suPass);
      await popupCdp.clickSelector("#btnPopupUnlock");

      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');
      await popupCdp.waitFor('document.getElementById("allItemsList").innerText.includes("SingleUserSentinel")');

      // Verify wire headers: POST /api/auth/zk/local-session sent Origin, GET /api/vault/blob omitted Origin & carried Bearer token
      const lsReq = suProxy.captured.find(r => r.method === "POST" && r.url === "/api/auth/zk/local-session");
      assert.ok(lsReq, "Expected real Chromium MV3 POST /api/auth/zk/local-session");
      assert.equal(lsReq.statusCode, 200);
      assert.equal(lsReq.headers.origin, `chrome-extension://${browser.extId}`);

      const blobGet = suProxy.captured.find(r => r.method === "GET" && r.url === "/api/vault/blob");
      assert.ok(blobGet, "Expected real Chromium MV3 GET /api/vault/blob");
      assert.equal(blobGet.headers.origin, undefined, "Confirmed real Chromium MV3 SW omits Origin header on GET");
      assert.match(blobGet.headers.authorization || "", /^Bearer /);
      assert.equal(blobGet.statusCode, 200);

      assertZeroLeaks(suProxy.captured, [suPass, "SingleUserSentinel", "SuItemSecret!1"], "Scenario 1");
    });

    // --------------------------------------------------------------------------
    // Scenario 2: Multi-User ZK Register / Unlock / 2FA + 404 Non-ZK Fail-Closed
    // --------------------------------------------------------------------------
    let alice2faSecret = null;
    const alicePass = "CdpAliceMaster!2026";
    await test("CDP Scenario 2: Multi-user ZK Register/Unlock/2FA + 404 non-ZK fail-closed + non-enumerating legacy hint", async () => {
      mock404 = await startMock404NonZkServer();
      muSrv = await startBackendServer(muDir);
      muProxy = await startCaptureProxy("127.0.0.1", muSrv.port);

      // Lock first
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
      await browser.swCdp.waitFor('(async () => !(await chrome.storage.session.get("vaultKeyB64")).vaultKeyB64)()');

      // Switch to 404 non-ZK mock server
      await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
      await popupCdp.typeIntoSelector("#lockedServerUrlInput", mock404.baseUrl);
      await popupCdp.clickSelector("#btnLockedSaveServerUrl");
      await popupCdp.waitFor('document.getElementById("currentServerLabel").textContent === ' + JSON.stringify(mock404.baseUrl));

      // Attempt unlock -> fails closed with unsupported_zk_server, zero plaintext fallback
      const nonZkPass = "NonZkSecretPass!2026";
      await popupCdp.typeIntoSelector("#popupUsername", "alice_old");
      await popupCdp.typeIntoSelector("#popupMasterPass", nonZkPass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('document.getElementById("popupUnlockError").style.display === "block"');
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');

      // Attempt register -> fails closed with unsupported_zk_server
      await popupCdp.clickSelector("#btnToggleAuthMode");
      await popupCdp.typeIntoSelector("#popupUsername", "alice_new");
      await popupCdp.typeIntoSelector("#popupMasterPass", nonZkPass);
      await popupCdp.typeIntoSelector("#popupConfirmPass", nonZkPass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('document.getElementById("popupUnlockError").style.display === "block"');

      assert.equal(mock404.captured.some(r => r.url.includes("/api/vault/unlock") || r.url.includes("/api/auth/login") || r.url.includes("/api/auth/register")), false);
      assertZeroLeaks(mock404.captured, [nonZkPass], "Scenario 2 404 fail-closed");

      // Switch to multi-user v2 server
      await popupCdp.clickSelector("#btnToggleAuthMode"); // back to unlock mode
      await popupCdp.typeIntoSelector("#lockedServerUrlInput", muProxy.baseUrl);
      await popupCdp.clickSelector("#btnLockedSaveServerUrl");
      await popupCdp.waitFor('document.getElementById("currentServerLabel").textContent === ' + JSON.stringify(muProxy.baseUrl));

      // Register cdp_alice
      await popupCdp.clickSelector("#btnToggleAuthMode");
      await popupCdp.typeIntoSelector("#popupUsername", "cdp_alice");
      await popupCdp.typeIntoSelector("#popupMasterPass", alicePass);
      await popupCdp.typeIntoSelector("#popupConfirmPass", alicePass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');

      // Enable 2FA on cdp_alice via active session token from SW session storage
      const aliceToken = await browser.swCdp.eval(`(async () => (await chrome.storage.session.get("vaultSessionToken")).vaultSessionToken)()`);
      assert.ok(aliceToken, "Expected vaultSessionToken in session storage");
      const setup2fa = await (await fetch(`${muSrv.baseUrl}/api/auth/2fa/setup`, {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}`, "Content-Type": "application/json" },
        body: "{}"
      })).json();
      assert.ok(setup2fa.secret);
      alice2faSecret = setup2fa.secret;
      const enable2faRes = await fetch(`${muSrv.baseUrl}/api/auth/2fa/enable`, {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ code: totpNow(setup2fa.secret) })
      });
      assert.equal(enable2faRes.status, 200);

      // Lock -> Register->Lock keeps Migrate Legacy Vault row visible, and wrong password shows link (?action=migrate-legacy)
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
      assert.equal(
        await popupCdp.eval('document.getElementById("popupMigrateLegacyRow").style.display'),
        "block",
        "Register -> Quick Lock must keep #popupMigrateLegacyRow visible"
      );
      await popupCdp.typeIntoSelector("#popupMasterPass", "WrongMultiPass!999");
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('document.getElementById("legacyUpgradeBox").style.display === "block"');
      const legacyHref = await popupCdp.eval('document.getElementById("linkLegacyUpgrade").href');
      const legacyRel = await popupCdp.eval('document.getElementById("linkLegacyUpgrade").rel');
      assert.equal(legacyHref, `${muProxy.baseUrl}/?action=migrate-legacy`);
      assert.ok(legacyRel.includes("noopener") && legacyRel.includes("noreferrer"));

      // 2FA unlock
      await popupCdp.typeIntoSelector("#popupMasterPass", alicePass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('document.getElementById("popup2faWrapper").style.display === "block"');
      await popupCdp.typeIntoSelector("#popup2faCode", totpNow(setup2fa.secret));
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');

      assertZeroLeaks(muProxy.captured, [alicePass, "WrongMultiPass!999"], "Scenario 2 multi-user");
    });

    // --------------------------------------------------------------------------
    // Scenario 3: Traditional POST /login -> 302 /dashboard Save & 200 Error Suppression
    // --------------------------------------------------------------------------
    siteSrv = await startTestLoginSite();
    const user1faPass = "CdpUser1FaMaster!2026";
    // Lock and register 1FA user cdp_user for Scenarios 3-5
    await popupCdp.clickSelector("#btnQuickLock");
    await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
    await popupCdp.clickSelector("#btnToggleAuthMode");
    await popupCdp.typeIntoSelector("#popupUsername", "cdp_user");
    await popupCdp.typeIntoSelector("#popupMasterPass", user1faPass);
    await popupCdp.typeIntoSelector("#popupConfirmPass", user1faPass);
    await popupCdp.clickSelector("#btnPopupUnlock");
    await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');

    await test("CDP Scenario 3: Traditional POST /login -> 302 /dashboard save banner & 200 error suppression", async () => {
      const openedPage = await browser.openTab(`http://127.0.0.1:${siteSrv.port}/login`);
      pageCdp = openedPage.cdp;
      await pageCdp.waitFor('document.querySelector(".au1-field-badge")');

      // 1. Failed login -> POST /login 200 error -> suppresses save banner & wipes pendingLoginSaves
      await pageCdp.typeIntoSelector("#u", "alice_302");
      await pageCdp.typeIntoSelector("#p", "Wrong302Pass!");
      await pageCdp.clickSelector("#btnLoginSubmit");
      await pageCdp.waitFor('document.getElementById("loginErr")');
      await sleep(450);
      assert.equal(await pageCdp.eval('document.getElementById("au1-save-banner")'), null, "Failed 200 login must NOT show save banner");
      const pendingAfterFail = await browser.swCdp.eval('(async () => (await chrome.storage.session.get("pendingLoginSaves")).pendingLoginSaves)()');
      assert.equal(pendingAfterFail, undefined, "Failed 200 login must wipe pendingLoginSaves");

      // 2. Successful login -> POST /login 302 -> /dashboard -> shows save banner -> saves to encrypted vault
      await pageCdp.typeIntoSelector("#u", "alice_302");
      await pageCdp.typeIntoSelector("#p", "ValidPass!302");
      await pageCdp.clickSelector("#btnLoginSubmit");
      await pageCdp.waitFor('window.location.pathname === "/dashboard" && document.getElementById("au1-save-banner")');

      const bannerText = await pageCdp.eval('document.getElementById("au1-save-banner").innerText');
      assert.ok(bannerText.includes("alice_302"));
      assert.equal(bannerText.includes("ValidPass!302"), false, "Save banner must NEVER display or hold plaintext password");

      await pageCdp.clickSelector("#btnConfirmAu1Save");
      await pageCdp.waitFor('document.getElementById("au1-save-banner")?.innerText.includes("Password Saved")');

      const itemsSaved = await popupCdp.eval(`new Promise(r => chrome.runtime.sendMessage({ action: "getItems" }, r))`);
      assert.ok(itemsSaved.items.some(it => it.username === "alice_302" && it.password === "ValidPass!302"), "302 save banner must persist credential to encrypted vault");
    });

    // --------------------------------------------------------------------------
    // Scenario 4: SPA "Continue" Login: 401 Suppression, DOM Swap Save & "Never"
    // --------------------------------------------------------------------------
    await test("CDP Scenario 4: SPA Continue button 401 suppression + DOM swap save + Never origin suppression", async () => {
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/spa`);
      await pageCdp.waitFor('window.location.pathname === "/spa" && document.getElementById("btnContinue")');
      await pageCdp.waitFor('document.querySelector(".au1-field-badge")');

      // Show-password toggle must NOT capture candidate
      await pageCdp.typeIntoSelector("#spaUser", "spa_alice@test.local");
      await pageCdp.typeIntoSelector("#spaPass", "SpaSecret!2026");
      await pageCdp.clickSelector("#btnTogglePw");
      await sleep(250);
      assert.equal(await pageCdp.eval('document.getElementById("au1-save-banner")'), null);
      assert.equal(await browser.swCdp.eval('(async () => (await chrome.storage.session.get("pendingLoginSaves")).pendingLoginSaves)()'), undefined);

      // Failed SPA Continue (401 + visible alert + visible password) -> suppresses banner
      await pageCdp.typeIntoSelector("#spaPass", "WrongSpaPass!1");
      await pageCdp.clickSelector("#btnContinue");
      await pageCdp.waitFor('document.getElementById("spaErr").style.display === "block"');
      await sleep(500);
      assert.equal(await pageCdp.eval('document.getElementById("au1-save-banner")'), null, "SPA 401 failure must suppress save banner");

      // Valid SPA Continue (200 + pushState + DOM swap) -> shows save banner & saves
      await pageCdp.typeIntoSelector("#spaPass", "SpaSecret!2026");
      await pageCdp.clickSelector("#btnContinue");
      await pageCdp.waitFor('document.getElementById("spaHomeHeading") && document.getElementById("au1-save-banner")');

      await pageCdp.clickSelector("#btnConfirmAu1Save");
      await pageCdp.waitFor('document.getElementById("au1-save-banner")?.innerText.includes("Password Saved")');
      const itemsAfterSpa = await popupCdp.eval(`new Promise(r => chrome.runtime.sendMessage({ action: "getItems" }, r))`);
      assert.ok(itemsAfterSpa.items.some(it => it.username === "spa_alice@test.local" && it.password === "SpaSecret!2026"));

      // Test "Never" suppression on second origin http://localhost:<sitePort>
      const neverOriginUrl = `http://localhost:${siteSrv.port}/spa`;
      await pageCdp.navigate(neverOriginUrl);
      await pageCdp.waitFor('window.location.hostname === "localhost" && document.getElementById("btnContinue")');
      await pageCdp.typeIntoSelector("#spaUser", "never_user@test.local");
      await pageCdp.typeIntoSelector("#spaPass", "NeverSecret!2026");
      await pageCdp.clickSelector("#btnContinue");
      await pageCdp.waitFor('document.getElementById("spaHomeHeading") && document.getElementById("au1-save-banner")');

      await pageCdp.clickSelector("#btnIgnoreAu1Save");
      await pageCdp.waitFor('!document.getElementById("au1-save-banner")');

      // Reload /spa on localhost and log in again -> Never suppresses save banner
      await pageCdp.navigate(neverOriginUrl);
      await pageCdp.waitFor('document.getElementById("btnContinue")');
      await pageCdp.typeIntoSelector("#spaUser", "never_user2@test.local");
      await pageCdp.typeIntoSelector("#spaPass", "NeverSecret!2026");
      await pageCdp.clickSelector("#btnContinue");
      await pageCdp.waitFor('document.getElementById("spaHomeHeading")');
      await sleep(600);
      assert.equal(await pageCdp.eval('document.getElementById("au1-save-banner")'), null, "Never origin must suppress future save prompts");
    });

    // --------------------------------------------------------------------------
    // Scenario 5: Locked Dropdown "Sign in / Unlock" -> Popup Unlock -> Live Refresh
    // --------------------------------------------------------------------------
    await test("CDP Scenario 5: Locked dropdown Sign in/Unlock -> popup unlock -> open dropdown auto-refreshes & autofills", async () => {
      // Lock vault via popup
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');

      // Navigate page tab to /login where alice_302 was saved
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/login`);
      await pageCdp.waitFor('window.location.pathname === "/login" && document.querySelector(".au1-field-badge")');

      // Click badge -> locked dropdown renders with Sign in / Unlock Au1Password button
      await pageCdp.clickSelector(".au1-field-badge");
      await pageCdp.waitFor('document.querySelector(".au1-autofill-dropdown .au1-dd-unlock-btn")');
      const btnText = await pageCdp.eval('document.querySelector(".au1-dd-unlock-btn").innerText');
      assert.match(btnText, /Sign in \/ Unlock Au1Password/);

      const beforeTargets = await browser.listTargets();
      const beforeIds = new Set(beforeTargets.map(t => t.id));

      // Click the interactive unlock CTA inside the open dropdown
      await pageCdp.clickSelector(".au1-dd-unlock-btn");

      // Find the newly opened popup target (either action popup or fallback windows.create ?from=dropdown&tabId=...)
      let launchedPopupTarget = null;
      for (let i = 0; i < 40; i += 1) {
        const targets = await browser.listTargets();
        launchedPopupTarget = targets.find(
          t => !beforeIds.has(t.id) && t.url.startsWith(`chrome-extension://${browser.extId}/popup/popup.html`)
        );
        if (launchedPopupTarget) break;
        await sleep(100);
      }
      assert.ok(launchedPopupTarget, "Clicking locked dropdown CTA must launch extension unlock popup");

      const launchedCdp = await browser.connectTarget(launchedPopupTarget);
      try {
        await launchedCdp.waitFor('document.getElementById("popupMasterPass") && document.getElementById("activeSiteHost")');
        const detectedHost = await launchedCdp.eval('document.getElementById("activeSiteHost").textContent');
        assert.equal(detectedHost, "127.0.0.1", "Launched popup must resolve originating tab host, not extension id");

        const userVisible = await launchedCdp.eval('document.getElementById("usernameInputWrapper").style.display !== "none"');
        if (userVisible) {
          await launchedCdp.typeIntoSelector("#popupUsername", "cdp_user");
        }
        await launchedCdp.typeIntoSelector("#popupMasterPass", user1faPass);
        await launchedCdp.clickSelector("#btnPopupUnlock");
      } finally {
        launchedCdp.close();
      }

      // Open dropdown on /login must automatically refresh with saved login for 127.0.0.1
      await pageCdp.waitFor('(() => { const dd = document.querySelector(".au1-autofill-dropdown"); return dd && !dd.querySelector(".au1-dd-unlock-btn") && dd.innerText.includes("alice_302"); })()');

      // Click the refreshed credential row -> autofills username & password on page
      await pageCdp.clickSelector(".au1-autofill-dropdown div[style*='cursor: pointer']");
      await pageCdp.waitFor('document.getElementById("u").value === "alice_302" && document.getElementById("p").value === "ValidPass!302"');
    });

    // --------------------------------------------------------------------------
    // Scenario 6: 2FA Account Locked-Vault Save Recovery & Dropdown CTA Unlock (HIGH-2)
    // --------------------------------------------------------------------------
    await test("CDP Scenario 6: 2FA locked-vault save recovery + 2FA dropdown Sign in/Unlock -> live refresh & popup close", async () => {
      assert.ok(alice2faSecret, "Expected 2FA secret from Scenario 2");
      const unlockLaunchedPopup2fa = async () => {
        const beforeTargets = await browser.listTargets();
        const beforeIds = new Set(beforeTargets.map(t => t.id));
        return {
          beforeIds,
          async attachAndUnlock() {
            let launchedTarget = null;
            for (let i = 0; i < 40; i += 1) {
              const targets = await browser.listTargets();
              launchedTarget = targets.find(
                t => !beforeIds.has(t.id) && t.url.startsWith(`chrome-extension://${browser.extId}/popup/popup.html`)
              );
              if (launchedTarget) break;
              await sleep(100);
            }
            assert.ok(launchedTarget, "Expected extension unlock popup target to launch");
            const launchedCdp = await browser.connectTarget(launchedTarget);
            try {
              await launchedCdp.waitFor('document.getElementById("popupMasterPass")');
              const userVisible = await launchedCdp.eval('document.getElementById("usernameInputWrapper").style.display !== "none"');
              if (!userVisible) {
                await launchedCdp.clickSelector("#btnSwitchAccount");
                await launchedCdp.waitFor('document.getElementById("usernameInputWrapper").style.display !== "none"');
              }
              await launchedCdp.typeIntoSelector("#popupUsername", "cdp_alice");
              await launchedCdp.typeIntoSelector("#popupMasterPass", alicePass);
              await launchedCdp.clickSelector("#btnPopupUnlock");
              await launchedCdp.waitFor('document.getElementById("popup2faWrapper").style.display === "block"');
              await launchedCdp.typeIntoSelector("#popup2faCode", totpNow(alice2faSecret));
              await launchedCdp.clickSelector("#btnPopupUnlock");
              const deadline = Date.now() + 12000;
              while (Date.now() < deadline) {
                const targets = await browser.listTargets();
                if (!targets.some(t => t.id === launchedTarget.id)) {
                  break;
                }
                let state = null;
                try {
                  state = await launchedCdp.eval(`({
                    locked: document.body.classList.contains("vault-locked"),
                    errDisplay: document.getElementById("popupUnlockError")?.style.display || "",
                    errText: document.getElementById("popupUnlockError")?.textContent || ""
                  })`);
                } catch (_) {
                  break;
                }
                if (state && state.errDisplay === "block" && state.errText) {
                  throw new Error(`2FA popup unlock failed (url=${launchedTarget.url}): ${state.errText}`);
                }
                if (state && !state.locked) {
                  break;
                }
                await sleep(75);
              }
            } finally {
              launchedCdp.close();
            }
            // Wait for launched popup (?from=dropdown window or action_popup) to close automatically on unlock
            let closed = false;
            for (let i = 0; i < 40; i += 1) {
              const targets = await browser.listTargets();
              if (!targets.some(t => t.id === launchedTarget.id)) {
                closed = true;
                break;
              }
              await sleep(100);
            }
            assert.equal(closed, true, `Auxiliary popup window must close cleanly after 2FA unlock (url=${launchedTarget.url})`);
          }
        };
      };

      const lockPopupCleanly = async () => {
        await popupCdp.send("Page.bringToFront");
        await popupCdp.eval("window.location.reload()");
        await popupCdp.waitFor('!document.body.classList.contains("vault-locked") && document.getElementById("btnQuickLock")');
        await popupCdp.clickSelector("#btnQuickLock");
        await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
        await browser.swCdp.waitFor('(async () => !(await chrome.storage.session.get("vaultKeyB64")).vaultKeyB64)()');
        await pageCdp.send("Page.bringToFront");
      };

      // Part A: Log in while locked -> #au1-save-banner shows Unlock -> 2FA unlock preserves pendingLoginSaves & saves
      await lockPopupCleanly();
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/login`);
      await pageCdp.waitFor('window.location.pathname === "/login" && document.querySelector(".au1-field-badge")');
      await pageCdp.typeIntoSelector("#u", "tfa_rec_user");
      await pageCdp.typeIntoSelector("#p", "ValidPass!302");
      await pageCdp.clickSelector("#btnLoginSubmit");
      await pageCdp.waitFor('window.location.pathname === "/dashboard" && document.getElementById("au1-save-banner")');
      await pageCdp.waitFor('document.getElementById("au1SaveLockedRow")?.style.display === "flex"');

      const recLauncher = await unlockLaunchedPopup2fa();
      await pageCdp.clickSelector("#btnUnlockAu1Save");
      await recLauncher.attachAndUnlock();

      await pageCdp.waitFor('document.getElementById("au1SaveLockedRow")?.style.display === "none"');
      await pageCdp.clickSelector("#btnConfirmAu1Save");
      await pageCdp.waitFor('document.getElementById("au1-save-banner")?.innerText.includes("Password Saved")');

      const aliceItems = await popupCdp.eval(`new Promise(r => chrome.runtime.sendMessage({ action: "getItems" }, r))`);
      assert.ok(aliceItems.items.some(it => it.username === "tfa_rec_user" && it.password === "ValidPass!302"), "2FA recovery unlock must preserve and save pendingLoginSaves");

      // Part B: Lock -> locked dropdown CTA -> 2FA unlock -> open dropdown refreshes & popup closes
      await lockPopupCleanly();
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/login`);
      await pageCdp.waitFor('window.location.pathname === "/login" && document.querySelector(".au1-field-badge")');
      await pageCdp.clickSelector(".au1-field-badge");
      await pageCdp.waitFor('document.querySelector(".au1-autofill-dropdown .au1-dd-unlock-btn")');

      const ddLauncher = await unlockLaunchedPopup2fa();
      await pageCdp.clickSelector(".au1-dd-unlock-btn");
      await ddLauncher.attachAndUnlock();

      await pageCdp.waitFor('(() => { const dd = document.querySelector(".au1-autofill-dropdown"); return dd && !dd.querySelector(".au1-dd-unlock-btn") && dd.innerText.includes("tfa_rec_user"); })()');
      await pageCdp.clickSelector(".au1-autofill-dropdown div[style*='cursor: pointer']");
      await pageCdp.waitFor('document.getElementById("u").value === "tfa_rec_user" && document.getElementById("p").value === "ValidPass!302"');
    });

    // --------------------------------------------------------------------------
    // Scenario 7: Create ZK Account with Recovery Key — Duplicate Username 409 & Retry
    // --------------------------------------------------------------------------
    await test("CDP Scenario 7: Create ZK Account with Recovery Key duplicate username shows clear error & retry with fresh username succeeds", async () => {
      await popupCdp.send("Page.bringToFront");
      await popupCdp.eval("window.location.reload()");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked") && document.getElementById("btnQuickLock")');
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
      await browser.swCdp.waitFor('(async () => !(await chrome.storage.session.get("vaultKeyB64")).vaultKeyB64)()');

      muProxy.clear();
      const dupPass = "CdpDupRegMaster!2026";
      await popupCdp.clickSelector("#btnToggleAuthMode");
      await popupCdp.clickSelector("#popupRegWithRecoveryChk");
      await popupCdp.waitFor('(document.getElementById("popupRegRecoveryDisplay")?.value || "").startsWith("au1rk1_")');
      const regRecKey = await popupCdp.eval('document.getElementById("popupRegRecoveryDisplay").value');
      await popupCdp.clickSelector("#popupRegRecoverySavedChk");
      await popupCdp.typeIntoSelector("#popupRegRecoveryVerifyInput", regRecKey);

      // (a) Duplicate username (case-variant of existing cdp_alice) -> 409 username_taken
      await popupCdp.typeIntoSelector("#popupUsername", "CDP_Alice");
      await popupCdp.typeIntoSelector("#popupMasterPass", dupPass);
      await popupCdp.typeIntoSelector("#popupConfirmPass", dupPass);
      await popupCdp.clickSelector("#btnPopupUnlock");

      await popupCdp.waitFor('document.getElementById("popupUnlockError").style.display === "block"');
      const dupUiState = await popupCdp.eval(`({
        err: document.getElementById("popupUnlockError").textContent,
        legacyVisible: document.getElementById("legacyUpgradeBox").style.display,
        pw: document.getElementById("popupMasterPass").value,
        cpw: document.getElementById("popupConfirmPass").value,
        rver: document.getElementById("popupRegRecoveryVerifyInput").value
      })`);
      assert.ok(dupUiState.err.includes("CDP_Alice"), `Expected username in error, got: ${dupUiState.err}`);
      assert.match(dupUiState.err, /already taken/i);
      assert.equal(dupUiState.err.includes("Unable to process recovery request"), false);
      assert.equal(dupUiState.legacyVisible, "block");
      assert.equal(dupUiState.pw, dupPass, "Popup must preserve master password on duplicate-username 409");
      assert.equal(dupUiState.cpw, dupPass, "Popup must preserve confirm password on duplicate-username 409");
      assert.equal(dupUiState.rver, regRecKey, "Popup must preserve Recovery Key verification on duplicate-username 409");

      // (b) Edit ONLY username to fresh name with SAME Recovery Key -> immediately succeeds 200 & unlocks
      await popupCdp.typeIntoSelector("#popupUsername", "cdp_fresh_rec");
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');

      const regRequests = muProxy.captured.filter(r => r.method === "POST" && r.url === "/api/auth/zk/register");
      assert.equal(regRequests.length, 2);
      assert.equal(regRequests[0].statusCode, 409);
      assert.equal(JSON.parse(regRequests[0].respText).code, "username_taken");
      assert.equal(regRequests[1].statusCode, 200);
      const okBody = JSON.parse(regRequests[1].respText);
      assert.equal(okBody.recovery_enrolled, true);
      assert.equal(okBody.recovery_generation, 1);

      const clearedAfterRetry = await popupCdp.eval('document.getElementById("popupMasterPass").value === "" && document.getElementById("popupConfirmPass").value === "" && document.getElementById("popupRegRecoveryVerifyInput").value === ""');
      assert.equal(clearedAfterRetry, true);
      assertZeroLeaks(muProxy.captured, [dupPass, regRecKey], "Scenario 7");
    });

    assert.deepEqual(browser.swCdp.exceptions, [], `SW uncaught exceptions: ${browser.swCdp.exceptions.join("; ")}`);
    assert.deepEqual(browser.swCdp.consoleErrors, [], `SW console errors: ${browser.swCdp.consoleErrors.join("; ")}`);
    assertZeroLeaks(muProxy.captured, [alicePass, user1faPass, "ValidPass!302", "SpaSecret!2026", "NeverSecret!2026"], "All scenarios");
  } finally {
    popupCdp?.close();
    pageCdp?.close();
    await browser.cleanup();
    await suProxy?.close();
    await muProxy?.close();
    await mock404?.close();
    await siteSrv?.close();
    if (suSrv?.proc) suSrv.proc.kill("SIGKILL");
    if (muSrv?.proc) muSrv.proc.kill("SIGKILL");
    fs.rmSync(suDir, { recursive: true, force: true });
    fs.rmSync(muDir, { recursive: true, force: true });
  }

  console.log(`\nChromium MV3 CDP QA Summary: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
