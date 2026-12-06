#!/usr/bin/env node
/**
 * Live Chromium MV3 CDP End-to-End UX & Feature QA Suite
 *
 * Exercises newly added extension UX features inside real Headless Chromium against
 * the unpacked MV3 extension and a real isolated app/server.py instance:
 *   Scenario 1: Settings UI (EN & TH), Auto-Lock on/off toggle & custom timeout (3 min)
 *   Scenario 2: Quick PIN setup (2468), Lock, wrong PIN (9999 -> 4 left), unlock, 5-attempt lockout
 *   Scenario 3: Floating icon stuck-bug stress tests (SPA unmount, modal display/opacity,
 *               inner 120px overflow:auto scroll, live #settingShowAutofillIcon toggle)
 *   Scenario 4: Autofill dropdown (zero generators, rapid double-click <= 1, live toggle)
 *   Scenario 5: Live UX audit at Chrome's 380x600 popup viewport in EN & TH
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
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
const results = [];
const uxFindings = [];

function recordFinding(severity, area, title, detail) {
  uxFindings.push({ severity, area, title, detail });
}

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    results.push({ name, status: "PASS", error: null });
    console.log(`  \x1b[32mPASS\x1b[0m: ${name}`);
  } catch (err) {
    failed += 1;
    results.push({ name, status: "FAIL", error: err.message || String(err) });
    console.log(`  \x1b[31mFAIL\x1b[0m: ${name}`);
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

async function startBackendServer(dataDir) {
  const port = await getFreePort();
  const env = {
    ...process.env,
    AU1_DATA_DIR: dataDir,
    PORT: String(port),
    ALLOWED_HOSTS: "*"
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

async function startUxTestSite() {
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });

    if (urlPath === "/ux-spa") {
      res.end(`<!DOCTYPE html>
<html><head><title>SPA Mount Stress</title></head>
<body>
  <h1>SPA Dynamic Mount Stress</h1>
  <div id="spaMountRoot"></div>
  <script>
    window.mountLoginForm = function() {
      const root = document.getElementById("spaMountRoot");
      root.innerHTML = '<form id="dynLoginForm">'
        + '<input id="dynUser" name="username" type="text" autocomplete="username" placeholder="Username" style="width:260px;height:34px;display:block;margin-bottom:8px;">'
        + '<input id="dynPass" name="password" type="password" autocomplete="current-password" placeholder="Password" style="width:260px;height:34px;display:block;margin-bottom:8px;">'
        + '<button id="dynSubmit" type="submit">Log in</button>'
        + '</form>';
    };
    window.unmountLoginForm = function() {
      const f = document.getElementById("dynLoginForm");
      if (f) f.remove();
    };
  </script>
</body></html>`);
      return;
    }

    if (urlPath === "/ux-modal") {
      res.end(`<!DOCTYPE html>
<html><head><title>Modal Stress</title></head>
<body>
  <h1>Modal Visibility Stress</h1>
  <div id="loginModal" style="display:block; opacity:1; position:fixed; top:60px; left:60px; width:320px; padding:20px; background:#1e293b; border:1px solid #475569;">
    <form id="modalForm">
      <input id="modalUser" name="username" type="text" autocomplete="username" placeholder="Username" style="width:100%;height:34px;margin-bottom:8px;">
      <input id="modalPass" name="password" type="password" autocomplete="current-password" placeholder="Password" style="width:100%;height:34px;margin-bottom:8px;">
      <button id="modalSubmit" type="submit">Sign In</button>
    </form>
  </div>
</body></html>`);
      return;
    }

    if (urlPath === "/ux-scroll") {
      res.end(`<!DOCTYPE html>
<html><head><title>Inner Scroll Stress</title></head>
<body>
  <h1>Inner Scroll Container Stress</h1>
  <div id="innerScrollBox" style="height:120px; width:340px; overflow:auto; border:1px solid #475569; margin:40px; padding:10px;">
    <form id="scrollForm">
      <input id="scrollUser" name="username" type="text" autocomplete="username" placeholder="Username" style="width:280px;height:32px;display:block;margin-bottom:8px;">
      <input id="scrollPass" name="password" type="password" autocomplete="current-password" placeholder="Password" style="width:280px;height:32px;display:block;margin-bottom:8px;">
      <button id="scrollSubmit" type="submit">Sign In</button>
    </form>
    <div style="height:450px; padding-top:20px;">Bottom Scroll Spacer</div>
  </div>
</body></html>`);
      return;
    }

    if (urlPath === "/login") {
      res.end(`<!DOCTYPE html>
<html><head><title>UX Dropdown Login</title></head>
<body>
  <h1>Login Page</h1>
  <form id="loginForm" method="POST" action="/login">
    <input id="loginUser" name="username" type="text" autocomplete="username" placeholder="Username" style="width:280px;height:34px;display:block;margin-bottom:10px;">
    <input id="loginPass" name="password" type="password" autocomplete="current-password" placeholder="Password" style="width:280px;height:34px;display:block;margin-bottom:10px;">
    <button id="btnLoginSubmit" type="submit">Log in</button>
  </form>
</body></html>`);
      return;
    }

    res.end(`<!DOCTYPE html><html><body>OK</body></html>`);
  });

  await new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    port: server.address().port,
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

  async waitFor(predicateExpr, timeoutMs = 12000) {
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
      await sleep(70);
    }
    throw lastErr || new Error(`Timed out waiting for: ${predicateExpr}`);
  }

  async navigate(url) {
    await this.eval(`window.__au1NavNonce = (window.__au1NavNonce || 0) + 1;`);
    await this.send("Page.navigate", { url });
    await this.waitFor('!window.__au1NavNonce && document.readyState === "complete"');
  }

  async getCenter(selector) {
    await this.waitFor(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    })()`);
    return await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      el.scrollIntoView({ block: "center", inline: "center" });
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
  }

  async clickSelector(selector) {
    const box = await this.getCenter(selector);
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y });
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 1 });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 1 });
  }

  async rapidDoubleClickSelector(selector) {
    const box = await this.getCenter(selector);
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y });
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 1 });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 1 });
    await sleep(12);
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 2 });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 2 });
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

  async selectOption(selector, value) {
    await this.waitFor(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      return Boolean(el && !el.disabled);
    })()`);
    const ok = await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.scrollIntoView({ block: "center", inline: "center" });
      el.focus();
      el.value = ${JSON.stringify(value)};
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return el.value === ${JSON.stringify(value)};
    })()`);
    assert.equal(ok, true, `Failed to select "${value}" on ${selector}`);
  }

  async pressEscape() {
    await this.send("Input.dispatchKeyEvent", {
      type: "keyDown",
      key: "Escape",
      code: "Escape",
      windowsVirtualKeyCode: 27,
      nativeVirtualKeyCode: 27
    });
    await this.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      key: "Escape",
      code: "Escape",
      windowsVirtualKeyCode: 27,
      nativeVirtualKeyCode: 27
    });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function launchChromiumWithExtension() {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_ux_cdp_"));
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
  for (let i = 0; i < 60; i += 1) {
    const targets = await (await fetch(`${debugOrigin}/json/list`)).json();
    const swCandidates = targets.filter(t => t.type === "service_worker" && /^chrome-extension:\/\/[a-z]{32}\/background\.js$/.test(t.url));
    for (const cand of swCandidates) {
      const m = cand.url.match(/^chrome-extension:\/\/([a-z]{32})\//);
      if (!m) continue;
      const probe = new CDPClient(cand.webSocketDebuggerUrl);
      await probe.connect();
      try {
        const name = await probe.eval("chrome.runtime.getManifest()?.name");
        if (String(name || "").includes("Au1Password")) {
          await probe.send("Runtime.enable");
          return {
            extId: m[1],
            debugOrigin,
            swCdp: probe,
            async openTab(url) {
              const res = await fetch(`${debugOrigin}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
              const target = await res.json();
              const cdp = new CDPClient(target.webSocketDebuggerUrl);
              await cdp.connect();
              await cdp.send("Page.enable");
              await cdp.send("Runtime.enable");
              return { target, cdp };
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

async function seedFreshLocalVault(srv, extId, masterPass) {
  const salt = Au1Crypto.randomBytes(32);
  const { key } = await Au1Crypto.deriveVaultKeyWithRaw(masterPass, salt, 100000);
  const env = await Au1Crypto.encryptVaultEnvelope(
    {
      version: 1,
      items: [
        {
          id: "su_1",
          title: "SingleUserSentinel",
          url: "https://local.sentinel",
          username: "local_me",
          password: "SuItemSecret!1",
          type: "login"
        }
      ],
      folders: ["Personal"],
      created_at: Math.floor(Date.now() / 1000),
      updated_at: Math.floor(Date.now() / 1000)
    },
    key,
    { algorithm: "PBKDF2-HMAC-SHA256", salt_base64: Au1Crypto.bytesToBase64(salt), iterations: 100000 }
  );
  const res = await fetch(`${srv.baseUrl}/api/vault/blob`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Origin: `chrome-extension://${extId}` },
    body: JSON.stringify({ envelope: env })
  });
  assert.equal(res.status, 200, "Failed to seed fresh local vault");
}

async function inspectPopupLayoutAt380x600(popupCdp, viewName) {
  return await popupCdp.eval(`(() => {
    const vw = 380;
    const vh = 600;
    const docEl = document.documentElement;
    const body = document.body;
    const bodyStyle = getComputedStyle(body);
    const bodyOverflowY = bodyStyle.overflowY;
    const scrollW = docEl.scrollWidth;
    const scrollH = docEl.scrollHeight;
    const drawerOpen = getComputedStyle(document.getElementById("itemEditDrawer")).display !== "none";
    const clippedHoriz = [];
    const scrollableOverflowHoriz = [];
    const clippedVertLocked = [];
    const truncatedText = [];
    const selectors = "button, input, select, a, .setting-toggle-row, .tab-btn, .pill-btn, .badge";
    for (const el of document.querySelectorAll(selectors)) {
      if (el.closest("[inert]") || (el.offsetParent === null && getComputedStyle(el).position !== "fixed")) continue;
      if (drawerOpen && !el.closest("#itemEditDrawer")) continue;
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden") continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const label = el.id || el.dataset?.tab || (el.textContent || "").trim().slice(0, 32);
      if (r.left < -1 || r.right > vw + 1) {
        const horizScroller = el.closest(".category-pills");
        if (horizScroller) {
          scrollableOverflowHoriz.push({ label, left: Math.round(r.left), right: Math.round(r.right) });
        } else {
          clippedHoriz.push({ label, left: Math.round(r.left), right: Math.round(r.right) });
        }
      }
      if (bodyOverflowY === "hidden" && r.bottom > vh + 1) {
        clippedVertLocked.push({ label, top: Math.round(r.top), bottom: Math.round(r.bottom) });
      }
      if (
        (el.tagName === "BUTTON" || el.tagName === "A") &&
        el.scrollWidth > el.clientWidth + 3 &&
        cs.overflowX !== "visible"
      ) {
        truncatedText.push({ label, scrollWidth: el.scrollWidth, clientWidth: el.clientWidth });
      }
    }
    return {
      view: ${JSON.stringify(viewName)},
      lang: document.documentElement.lang,
      scrollWidth: scrollW,
      scrollHeight: scrollH,
      bodyScrollHeight: body.scrollHeight,
      lockedViewHeight: Math.round(document.getElementById("lockedView")?.getBoundingClientRect()?.height || 0),
      bodyOverflowY,
      clippedHoriz,
      scrollableOverflowHoriz,
      clippedVertLocked,
      truncatedText
    };
  })()`);
}

async function main() {
  console.log("\n=== Live Chromium MV3 CDP End-to-End UX Suite ===");

  const browser = await launchChromiumWithExtension();
  const suDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_ux_su_"));
  let suSrv = null;
  let siteSrv = null;
  let popupCdp = null;
  let pageCdp = null;
  const suPass = "UxLocalMaster!2026";
  let quickLockShowedPinImmediately = true;

  try {
    suSrv = await startBackendServer(suDir);
    siteSrv = await startUxTestSite();
    await seedFreshLocalVault(suSrv, browser.extId, suPass);

    const openedPopup = await browser.openTab(`chrome-extension://${browser.extId}/popup/popup.html`);
    popupCdp = openedPopup.cdp;
    await popupCdp.waitFor('document.body.classList.contains("vault-locked")');

    // ------------------------------------------------------------------------
    // Scenario 1: Settings UI (EN & TH), Auto-Lock Toggle & Custom Timeout
    // ------------------------------------------------------------------------
    await test("Scenario 1: Settings UI (EN & TH), Auto-Lock toggle & custom timeout (3 min)", async () => {
      // Point locked server switcher to isolated local server & unlock
      await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
      await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
      await popupCdp.typeIntoSelector("#lockedServerUrlInput", suSrv.baseUrl);
      await popupCdp.clickSelector("#btnLockedSaveServerUrl");
      await popupCdp.waitFor('document.getElementById("currentServerLabel").textContent === ' + JSON.stringify(suSrv.baseUrl));

      await popupCdp.typeIntoSelector("#popupMasterPass", suPass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');
      await popupCdp.waitFor('document.getElementById("allItemsList").innerText.includes("SingleUserSentinel")');

      // Audit tab label vs content
      const settingsTabBtnText = await popupCdp.eval('document.querySelector(".tab-btn[data-tab=settings]")?.innerText?.trim()');
      if (settingsTabBtnText === "Health") {
        recordFinding(
          "rough_edge",
          "Navigation / IA",
          "Settings tab button is still labeled 'Health' (TH: 'ความปลอดภัย')",
          `The tab button .tab-btn[data-tab="settings"] reads "${settingsTabBtnText}", yet contains Server Connection, Security & Auto-Lock, Quick PIN, Autofill & Display, Suppressed Sites, and Recovery Key settings.`
        );
      }

      // Open Settings tab
      await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
      await popupCdp.waitFor('document.getElementById("tabSettings").style.display === "flex"');

      // Verify controls visible and interactive in EN
      const baseControls = [
        "#settingAutoLockEnabled",
        "#settingAutoLockMins",
        "#settingLockMode",
        "#settingShowAutofillIcon",
        "#settingShowAutofillDropdown",
        "#settingShowSaveBanner",
        "#settingShowInlineToast"
      ];
      const checkVisibleEnabled = async (ids) => {
        return await popupCdp.eval(`(() => {
          return ${JSON.stringify(ids)}.map(sel => {
            const el = document.querySelector(sel);
            if (!el) return { sel, missing: true };
            const r = el.getBoundingClientRect();
            const cs = getComputedStyle(el);
            return {
              sel,
              visible: r.width > 0 && r.height > 0 && cs.display !== "none" && cs.visibility !== "hidden",
              disabled: Boolean(el.disabled)
            };
          });
        })()`);
      };

      const enStates = await checkVisibleEnabled(baseControls);
      for (const st of enStates) {
        assert.equal(st.missing, undefined, `Missing control ${st.sel} in EN`);
        assert.equal(st.visible, true, `Control ${st.sel} not visible in EN`);
        assert.equal(st.disabled, false, `Control ${st.sel} disabled in EN`);
      }

      // Select "custom" -> verify #settingAutoLockCustomMins becomes visible & interactive in EN
      await popupCdp.selectOption("#settingAutoLockMins", "custom");
      await popupCdp.waitFor('document.getElementById("customAutoLockRow").style.display === "flex"');
      const customEnState = await checkVisibleEnabled(["#settingAutoLockCustomMins", "#btnSaveCustomAutoLock"]);
      assert.equal(customEnState[0].visible && !customEnState[0].disabled, true, "#settingAutoLockCustomMins must be visible & interactive in EN");
      assert.equal(customEnState[1].visible && !customEnState[1].disabled, true, "#btnSaveCustomAutoLock must be visible & interactive in EN");

      const enLabels = await popupCdp.eval(`({
        autoLockTitle: document.getElementById("settingsAutoLockTitle")?.textContent,
        enabledLbl: document.getElementById("settingAutoLockEnabledLabel")?.textContent,
        lockModeLbl: document.getElementById("settingLockModeLabel")?.textContent,
        iconLbl: document.getElementById("settingShowAutofillIconLabel")?.textContent
      })`);
      assert.equal(enLabels.autoLockTitle, "Security & Auto-Lock");
      assert.equal(enLabels.enabledLbl, "Enable Auto-Lock");
      assert.equal(enLabels.lockModeLbl, "Lock Mode");
      assert.equal(enLabels.iconLbl, "Show floating icon on login fields");

      // Switch to TH via header language button and verify all controls remain visible, interactive & translated
      await popupCdp.clickSelector("#btnPopupLangToggle");
      await popupCdp.waitFor('document.documentElement.lang === "th"');
      const thStates = await checkVisibleEnabled([...baseControls, "#settingAutoLockCustomMins", "#btnSaveCustomAutoLock"]);
      for (const st of thStates) {
        assert.equal(st.visible, true, `Control ${st.sel} not visible in TH`);
        assert.equal(st.disabled, false, `Control ${st.sel} disabled in TH`);
      }
      const thLabels = await popupCdp.eval(`({
        autoLockTitle: document.getElementById("settingsAutoLockTitle")?.textContent,
        enabledLbl: document.getElementById("settingAutoLockEnabledLabel")?.textContent,
        lockModeLbl: document.getElementById("settingLockModeLabel")?.textContent,
        iconLbl: document.getElementById("settingShowAutofillIconLabel")?.textContent,
        dropdownLbl: document.getElementById("settingShowAutofillDropdownLabel")?.textContent,
        bannerLbl: document.getElementById("settingShowSaveBannerLabel")?.textContent,
        toastLbl: document.getElementById("settingShowInlineToastLabel")?.textContent
      })`);
      assert.equal(thLabels.autoLockTitle, "ความปลอดภัยและการล็อกอัตโนมัติ");
      assert.equal(thLabels.enabledLbl, "เปิดใช้การล็อกอัตโนมัติ");
      assert.equal(thLabels.lockModeLbl, "โหมดการล็อก");
      assert.equal(thLabels.iconLbl, "แสดงไอคอนลอยบนช่องกรอกเข้าสู่ระบบ");
      assert.equal(thLabels.dropdownLbl, "แสดงรายการดรอปดาวน์กรอกอัตโนมัติ");
      assert.equal(thLabels.bannerLbl, "แสดงแถบแจ้งเตือนบันทึก/อัปเดตรหัสหลังเข้าสู่ระบบ");
      assert.equal(thLabels.toastLbl, "แสดงการแจ้งเตือนบนหน้าเว็บ");

      // Switch back to EN via #settingLangSelect
      await popupCdp.selectOption("#settingLangSelect", "en");
      await popupCdp.waitFor('document.documentElement.lang === "en"');

      // Set custom timeout to 3 minutes & click Save
      await popupCdp.typeIntoSelector("#settingAutoLockCustomMins", "3");
      await popupCdp.clickSelector("#btnSaveCustomAutoLock");
      await popupCdp.waitFor(`(async () => {
        const d = await chrome.storage.local.get("extSettings");
        return d?.extSettings?.autoLockMins === 3 && d?.extSettings?.autoLockEnabled === true;
      })()`);

      let alarmDelayOk = false;
      const alarmDeadline = Date.now() + 4000;
      let alarmSet = null;
      while (Date.now() < alarmDeadline) {
        alarmSet = await browser.swCdp.eval(`(async () => await chrome.alarms.get("au1_auto_lock"))()`);
        if (alarmSet && alarmSet.name === "au1_auto_lock") {
          const deltaMs = alarmSet.scheduledTime - Date.now();
          if (deltaMs > 120_000 && deltaMs < 240_000) {
            alarmDelayOk = true;
            break;
          }
        }
        await sleep(80);
      }
      if (!alarmDelayOk) {
        const gotSec = alarmSet ? Math.round((alarmSet.scheduledTime - Date.now()) / 1000) : null;
        recordFinding(
          "bug",
          "Auto-Lock Alarm",
          "Saving custom 3-min auto-lock updated extSettings.autoLockMins=3 but did not reschedule au1_auto_lock to ~3 min",
          `Observed chrome.alarms.get("au1_auto_lock") delay=${gotSec}s (expected ~180s).`
        );
      }

      // Toggle #settingAutoLockEnabled OFF -> extSettings.autoLockEnabled === false & alarm cleared
      await popupCdp.clickSelector("#settingAutoLockEnabled");
      await popupCdp.waitFor(`(async () => {
        const d = await chrome.storage.local.get("extSettings");
        return d?.extSettings?.autoLockEnabled === false;
      })()`);
      await browser.swCdp.waitFor('(async () => !(await chrome.alarms.get("au1_auto_lock")))()', 4000);
      const alarmCleared = await browser.swCdp.eval(`(async () => await chrome.alarms.get("au1_auto_lock"))()`);
      assert.equal(alarmCleared, undefined, "Alarm au1_auto_lock must be cleared when Auto-Lock is toggled OFF");
      assert.equal(await popupCdp.eval('document.getElementById("settingAutoLockMins").disabled'), true);
      assert.equal(await popupCdp.eval('document.getElementById("settingAutoLockCustomMins").disabled'), true);

      // Toggle #settingAutoLockEnabled back ON -> alarm restored
      await popupCdp.clickSelector("#settingAutoLockEnabled");
      await popupCdp.waitFor(`(async () => {
        const d = await chrome.storage.local.get("extSettings");
        return d?.extSettings?.autoLockEnabled === true && d?.extSettings?.autoLockMins === 3;
      })()`);
      await browser.swCdp.waitFor('(async () => Boolean(await chrome.alarms.get("au1_auto_lock")))()', 4000);
      const restoredAlarm = await browser.swCdp.eval(`(async () => await chrome.alarms.get("au1_auto_lock"))()`);
      assert.ok(restoredAlarm && restoredAlarm.name === "au1_auto_lock", "Expected au1_auto_lock alarm restored after re-enabling");

      assert.equal(
        alarmDelayOk,
        true,
        `Expected au1_auto_lock alarm ~180s after saving custom 3m timeout, got ${alarmSet ? Math.round((alarmSet.scheduledTime - Date.now()) / 1000) : null}s`
      );
    });

    // ------------------------------------------------------------------------
    // Scenario 2a: Quick PIN Setup & Immediate Lock UI State
    // ------------------------------------------------------------------------
    await test("Scenario 2a: Quick PIN setup (2468) + #btnQuickLock wipes vaultKeyB64 & shows #pinUnlockBox", async () => {
      await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
      await popupCdp.waitFor('document.getElementById("tabSettings").style.display === "flex"');

      await popupCdp.typeIntoSelector("#inputPinNew", "2468");
      await popupCdp.typeIntoSelector("#inputPinConfirm", "2468");
      await popupCdp.clickSelector("#btnSavePin");

      await popupCdp.waitFor('document.getElementById("pinStatusBadge")?.textContent === "Configured"');
      await popupCdp.waitFor('document.getElementById("settingLockMode")?.value === "pin"');

      const settingsRes = await popupCdp.eval(`new Promise(r => chrome.runtime.sendMessage({ action: "getExtSettings" }, r))`);
      assert.equal(settingsRes.pinConfigured, true, "Expected pinConfigured === true");
      assert.equal(settingsRes.settings.lockMode, "pin", "Expected lockMode === 'pin'");

      // Click Quick Lock
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
      await browser.swCdp.waitFor('(async () => !(await chrome.storage.session.get("vaultKeyB64")).vaultKeyB64)()');

      // Wait briefly for lock response callback to update UI
      await sleep(250);
      const lockUiState = await popupCdp.eval(`({
        pinBoxDisplay: getComputedStyle(document.getElementById("pinUnlockBox")).display,
        pinBoxHeight: document.getElementById("pinUnlockBox").getBoundingClientRect().height,
        unlockFormDisplay: getComputedStyle(document.getElementById("popupUnlockForm")).display
      })`);

      if (lockUiState.pinBoxDisplay === "none") {
        quickLockShowedPinImmediately = false;
        recordFinding(
          "bug",
          "Quick PIN Lock",
          "Clicking #btnQuickLock leaves Master Password form visible instead of #pinUnlockBox",
          `extension/popup/popup.js handleLockVault() sets pinUnlockAvailableState = false and checks res?.pinUnlockAvailable on { action: "lock" }, but extension/background.js line 2893 responds with { success: true, data: { locked: true } } without pinUnlockAvailable. Observed after click: #pinUnlockBox display=${lockUiState.pinBoxDisplay}, #popupUnlockForm display=${lockUiState.unlockFormDisplay}. Reopening/reloading the popup reads getStatus and shows #pinUnlockBox.`
        );
      }

      assert.notEqual(lockUiState.pinBoxDisplay, "none", "#pinUnlockBox must become visible immediately after clicking #btnQuickLock");
      assert.ok(lockUiState.pinBoxHeight > 0, "#pinUnlockBox must have non-zero height after #btnQuickLock");
      assert.equal(lockUiState.unlockFormDisplay, "none", "#popupUnlockForm must be hidden when Quick PIN unlock is shown");
    });

    // ------------------------------------------------------------------------
    // Scenario 2b: Wrong PIN (9999 -> 4 left), Valid Unlock (2468) & 5-Attempt Lockout
    // ------------------------------------------------------------------------
    await test("Scenario 2b: Wrong PIN (4 remaining), PIN unlock (2468), and 5-attempt lockout wipe + Master Password fallback", async () => {
      const ensurePinBoxVisible = async () => {
        const isShown = await popupCdp.eval('getComputedStyle(document.getElementById("pinUnlockBox")).display !== "none"');
        if (!isShown) {
          await popupCdp.eval("window.location.reload()");
          await popupCdp.waitFor('document.body.classList.contains("vault-locked") && getComputedStyle(document.getElementById("pinUnlockBox")).display !== "none"');
        }
      };

      await ensurePinBoxVisible();

      // Wrong PIN 9999 -> remaining attempts 4
      await popupCdp.typeIntoSelector("#pinUnlockInput", "9999");
      await popupCdp.clickSelector("#btnUnlockWithPin");
      await popupCdp.waitFor('document.getElementById("pinUnlockError").style.display === "block" && document.getElementById("pinUnlockError").textContent.includes("4")');
      const err1Text = await popupCdp.eval('document.getElementById("pinUnlockError").textContent');
      assert.match(err1Text, /4/, `Expected remaining attempts (4) in error message, got: ${err1Text}`);

      // Correct PIN 2468 -> unlocks and renders items
      await popupCdp.typeIntoSelector("#pinUnlockInput", "2468");
      await popupCdp.clickSelector("#btnUnlockWithPin");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');
      await popupCdp.waitFor('document.getElementById("allItemsList").innerText.includes("SingleUserSentinel")');

      // Lock again -> enter wrong PIN 5 times -> PIN wiped & UI falls back to Master Password
      await popupCdp.clickSelector("#btnQuickLock");
      await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
      await browser.swCdp.waitFor('(async () => !(await chrome.storage.session.get("vaultKeyB64")).vaultKeyB64)()');
      await ensurePinBoxVisible();

      for (let attempt = 1; attempt <= 4; attempt += 1) {
        const expectedRemaining = 5 - attempt;
        await popupCdp.typeIntoSelector("#pinUnlockInput", "1111");
        await popupCdp.clickSelector("#btnUnlockWithPin");
        await popupCdp.waitFor(`document.getElementById("pinUnlockError").style.display === "block" && document.getElementById("pinUnlockError").textContent.includes(${JSON.stringify(String(expectedRemaining))})`);
      }

      // 5th wrong attempt triggers lockout
      await popupCdp.typeIntoSelector("#pinUnlockInput", "1111");
      await popupCdp.clickSelector("#btnUnlockWithPin");
      await popupCdp.waitFor('getComputedStyle(document.getElementById("popupUnlockForm")).display !== "none" && getComputedStyle(document.getElementById("pinUnlockBox")).display === "none"');

      const sessionAfterLockout = await browser.swCdp.eval(`(async () => await chrome.storage.session.get(["pinWrappedKey", "pinSalt", "pinIv", "pinAttempts", "pinMaxAttempts", "vaultKeyB64"]))()`);
      assert.equal(sessionAfterLockout.pinWrappedKey, undefined, "pinWrappedKey must be wiped after 5 wrong attempts");
      assert.equal(sessionAfterLockout.pinSalt, undefined, "pinSalt must be wiped after 5 wrong attempts");
      assert.equal(sessionAfterLockout.pinIv, undefined, "pinIv must be wiped after 5 wrong attempts");
      assert.equal(sessionAfterLockout.vaultKeyB64, undefined, "vaultKeyB64 must remain wiped");

      const fallbackErr = await popupCdp.eval('document.getElementById("popupUnlockError")?.textContent || ""');
      assert.match(fallbackErr, /Too many incorrect PIN attempts/i);

      // Re-unlock with Master Password for Scenarios 3-5
      await popupCdp.typeIntoSelector("#popupMasterPass", suPass);
      await popupCdp.clickSelector("#btnPopupUnlock");
      await popupCdp.waitFor('!document.body.classList.contains("vault-locked")');

      // Check post-lockout settings consistency (lockMode vs pinConfigured)
      const postLockoutSettings = await popupCdp.eval(`new Promise(r => chrome.runtime.sendMessage({ action: "getExtSettings" }, r))`);
      if (postLockoutSettings?.settings?.lockMode === "pin" && postLockoutSettings?.pinConfigured === false) {
        recordFinding(
          "rough_edge",
          "Quick PIN Lock",
          "After 5-attempt PIN lockout, Settings still shows Lock Mode = 'Quick PIN' while Quick PIN status is 'Not Set'",
          "Lockout clears PIN_SESSION_KEYS in chrome.storage.session, but extSettings.lockMode remains 'pin' in chrome.storage.local."
        );
      }
    });

    // ------------------------------------------------------------------------
    // Scenario 3: Floating Icon Stuck-Bug Stress Test in Real Chromium DOM
    // ------------------------------------------------------------------------
    await test("Scenario 3: Floating icon cleanup on SPA unmount, modal hide (display/opacity), inner 120px scroll & live icon toggle", async () => {
      const openedPage = await browser.openTab(`http://127.0.0.1:${siteSrv.port}/ux-spa`);
      pageCdp = openedPage.cdp;
      await pageCdp.waitFor('document.readyState === "complete"');

      // 3a. SPA dynamic mount -> badge appears -> unmount WITHOUT scrolling -> badge count drops to 0
      await pageCdp.eval("window.mountLoginForm()");
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length >= 1 && Array.from(document.querySelectorAll(".au1-field-badge")).some(b => getComputedStyle(b).display !== "none")');
      await pageCdp.eval("window.unmountLoginForm()");
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length === 0', 4000);

      // 3b. Modal with login inputs: hide via display:none and opacity:0
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/ux-modal`);
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length >= 1 && Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")');

      await pageCdp.eval('document.getElementById("loginModal").style.display = "none";');
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "none")', 4000);

      await pageCdp.eval('document.getElementById("loginModal").style.display = "block";');
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")', 4000);

      await pageCdp.eval('document.getElementById("loginModal").style.opacity = "0";');
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "none")', 4000);

      // 3c. Inner scrollable container (overflow: auto, height: 120px)
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/ux-scroll`);
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length >= 1 && Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")');

      // Audit partial scroll clipping (e.g. top input scrolled half out of container)
      await pageCdp.eval('document.getElementById("innerScrollBox").scrollTop = 28;');
      await sleep(150);
      const partialClip = await pageCdp.eval(`(() => {
        const box = document.getElementById("innerScrollBox").getBoundingClientRect();
        const badges = Array.from(document.querySelectorAll(".au1-field-badge")).filter(b => getComputedStyle(b).display !== "none");
        return badges.map(b => {
          const r = b.getBoundingClientRect();
          return { badgeTop: Math.round(r.top), boxTop: Math.round(box.top), protrudesTop: r.top < box.top };
        });
      })()`);
      if (partialClip.some(x => x.protrudesTop)) {
        recordFinding(
          "rough_edge",
          "Autofill Badge",
          "Floating badge briefly protrudes above overflow:auto container edge while input is partially clipped",
          `When #innerScrollBox scrollTop=28 partially clipped the input, visible badge top (${partialClip[0].badgeTop}px) sat above container top (${partialClip[0].boxTop}px) because getVisibleInputRect() checks full exit (rect.bottom <= pRect.top) rather than badge intersection.`
        );
      }

      // Scroll container completely past login inputs -> badges must hide automatically
      await pageCdp.eval('document.getElementById("innerScrollBox").scrollTop = 250;');
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "none")', 4000);

      // Scroll back up via real CDP mouseWheel -> badges reappear
      const scrollBoxCenter = await pageCdp.getCenter("#innerScrollBox");
      await pageCdp.send("Input.dispatchMouseEvent", {
        type: "mouseWheel",
        x: scrollBoxCenter.x,
        y: scrollBoxCenter.y,
        deltaX: 0,
        deltaY: -400
      });
      await pageCdp.waitFor('document.getElementById("innerScrollBox").scrollTop === 0', 3000);
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")', 4000);

      // 3d. Live settings toggle: #settingShowAutofillIcon OFF -> disappears live -> ON -> reappears live
      await pageCdp.navigate(`http://127.0.0.1:${siteSrv.port}/login`);
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length >= 1 && Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")');

      await popupCdp.send("Page.bringToFront");
      await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
      await popupCdp.waitFor('document.getElementById("tabSettings").style.display === "flex"');

      await popupCdp.clickSelector("#settingShowAutofillIcon");
      await popupCdp.waitFor('document.getElementById("settingShowAutofillIcon").checked === false');
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length === 0', 4000);

      await popupCdp.clickSelector("#settingShowAutofillIcon");
      await popupCdp.waitFor('document.getElementById("settingShowAutofillIcon").checked === true');
      // Badge DOM elements are injected immediately; bring page tab to front so Chromium rAF positions them visible
      await pageCdp.waitFor('document.querySelectorAll(".au1-field-badge").length >= 1', 4000);
      await pageCdp.send("Page.bringToFront");
      await pageCdp.waitFor('Array.from(document.querySelectorAll(".au1-field-badge")).every(b => getComputedStyle(b).display === "flex")', 4000);
    });

    // ------------------------------------------------------------------------
    // Scenario 4: Autofill Dropdown: Zero Generators & Live Toggle
    // ------------------------------------------------------------------------
    await test("Scenario 4: Autofill dropdown has zero generators, rapid double-click <= 1, and obeys live #settingShowAutofillDropdown toggle", async () => {
      // Save credential for test page host via real popup New Item drawer
      await popupCdp.send("Page.bringToFront");
      await popupCdp.clickSelector('.tab-btn[data-tab="vault"]');
      await popupCdp.waitFor('document.getElementById("tabVault").style.display === "flex"');
      await popupCdp.clickSelector("#btnNewItem");
      await popupCdp.waitFor('document.getElementById("itemEditDrawer").style.display === "flex"');

      await popupCdp.typeIntoSelector("#editTitle", "UX Dropdown Login");
      await popupCdp.typeIntoSelector("#editUsername", "dd_alice@test.local");
      await popupCdp.typeIntoSelector("#editPassword", "DdSecret!2026");
      await popupCdp.typeIntoSelector("#editUrl", `http://127.0.0.1:${siteSrv.port}`);
      await popupCdp.clickSelector("#btnDrawerSave");
      await popupCdp.waitFor('document.getElementById("itemEditDrawer").style.display === "none"');
      await popupCdp.waitFor('document.getElementById("allItemsList").innerText.includes("UX Dropdown Login")');

      // Switch to test login page and real-click the floating badge
      await pageCdp.send("Page.bringToFront");
      await pageCdp.waitFor('document.querySelector(".au1-field-badge") && getComputedStyle(document.querySelector(".au1-field-badge")).display === "flex"');
      await pageCdp.clickSelector(".au1-field-badge");
      await pageCdp.waitFor('document.querySelector(".au1-autofill-dropdown") && document.querySelector(".au1-autofill-dropdown").innerText.includes("dd_alice@test.local")');

      const ddAudit = await pageCdp.eval(`(() => {
        const dd = document.querySelector(".au1-autofill-dropdown");
        const buttons = Array.from(dd.querySelectorAll("button, [role='button']")).map(b => b.innerText.trim());
        const text = dd.innerText;
        return {
          text,
          buttons,
          hasGenText: /generate\\s*(password|username)|สุ่ม/i.test(text)
        };
      })()`);
      assert.equal(ddAudit.hasGenText, false, `Dropdown must not contain generator UI, got: ${ddAudit.text}`);
      assert.equal(ddAudit.buttons.length, 0, `Expected 0 generator buttons in dropdown, got: ${JSON.stringify(ddAudit.buttons)}`);

      // Close dropdown then rapidly double-click the badge -> verify at most 1 dropdown in DOM
      await pageCdp.pressEscape();
      await pageCdp.waitFor('document.querySelectorAll(".au1-autofill-dropdown").length === 0');
      await pageCdp.rapidDoubleClickSelector(".au1-field-badge");
      const immediateCount = await pageCdp.eval('document.querySelectorAll(".au1-autofill-dropdown").length');
      await sleep(350);
      const settledCount = await pageCdp.eval('document.querySelectorAll(".au1-autofill-dropdown").length');
      assert.ok(immediateCount <= 1, `Immediate dropdown count after rapid double-click must be <= 1, got ${immediateCount}`);
      assert.ok(settledCount <= 1, `Settled dropdown count after rapid double-click must be <= 1, got ${settledCount}`);

      // Toggle #settingShowAutofillDropdown OFF in popup -> click badge -> must NOT open
      await popupCdp.send("Page.bringToFront");
      await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
      await popupCdp.waitFor('document.getElementById("tabSettings").style.display === "flex"');
      await popupCdp.clickSelector("#settingShowAutofillDropdown");
      await popupCdp.waitFor('document.getElementById("settingShowAutofillDropdown").checked === false');
      await popupCdp.waitFor(`(async () => (await chrome.storage.local.get("extSettings"))?.extSettings?.showAutofillDropdown === false)()`);

      await pageCdp.send("Page.bringToFront");
      await pageCdp.waitFor('document.querySelectorAll(".au1-autofill-dropdown").length === 0', 3000);
      await pageCdp.clickSelector(".au1-field-badge");
      await sleep(450);
      assert.equal(await pageCdp.eval('document.querySelectorAll(".au1-autofill-dropdown").length'), 0, "Dropdown must NOT open when #settingShowAutofillDropdown is OFF");

      // Re-enable #settingShowAutofillDropdown and confirm autofill still works end-to-end
      await popupCdp.send("Page.bringToFront");
      await popupCdp.clickSelector("#settingShowAutofillDropdown");
      await popupCdp.waitFor('document.getElementById("settingShowAutofillDropdown").checked === true');
      await pageCdp.send("Page.bringToFront");
      await pageCdp.clickSelector(".au1-field-badge");
      await pageCdp.waitFor('document.querySelector(".au1-autofill-dropdown")?.innerText.includes("dd_alice@test.local")');
      await pageCdp.clickSelector(".au1-autofill-dropdown div[style*='cursor: pointer']");
      await pageCdp.waitFor('document.getElementById("loginUser").value === "dd_alice@test.local" && document.getElementById("loginPass").value === "DdSecret!2026"');
    });

    // ------------------------------------------------------------------------
    // Scenario 6: WebAuthn Passkey Interception (Priority #1) & ECDSA Verify
    // ------------------------------------------------------------------------
    await test("Scenario 6: WebAuthn Passkey interception (create + get) & OpenSSL ECDSA P-256 signature verification", async () => {
      const fromB64Url = (s) => {
        const norm = s.replace(/-/g, "+").replace(/_/g, "/");
        const pad = norm.length % 4 ? "=".repeat(4 - (norm.length % 4)) : "";
        return Buffer.from(norm + pad, "base64");
      };
      await pageCdp.send("Page.bringToFront");
      await pageCdp.navigate(`http://localhost:${siteSrv.port}/login`);
      await pageCdp.waitFor('window.__au1PasskeyInjected === true');

      // 1. Call navigator.credentials.create({ publicKey }) like GitLab 2FA
      await pageCdp.eval(`(() => {
        window.__pkCreate = null;
        window.__pkCreateErr = null;
        const challenge = new Uint8Array(32);
        crypto.getRandomValues(challenge);
        navigator.credentials.create({
          publicKey: {
            rp: { id: "localhost", name: "GitLab Local" },
            user: { id: new TextEncoder().encode("u-42"), name: "sysadmin07", displayName: "Sys Admin" },
            challenge,
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            attestation: "none"
          }
        }).then((c) => { window.__pkCreate = c.toJSON(); })
          .catch((e) => { window.__pkCreateErr = String(e); });
      })()`);

      await pageCdp.waitFor('!!document.querySelector("#au1PasskeySaveBtn")');
      await pageCdp.clickSelector("#au1PasskeySaveBtn");
      await pageCdp.waitFor('window.__pkCreate !== null || window.__pkCreateErr !== null');
      assert.equal(await pageCdp.eval("window.__pkCreateErr"), null);
      const created = await pageCdp.eval("window.__pkCreate");
      assert.ok(created?.id && created?.response?.attestationObject && created?.response?.publicKey, "Expected valid WebAuthn create response");

      // 2. Call navigator.credentials.get({ publicKey }) for Sign-In
      await pageCdp.eval(`(() => {
        window.__pkGet = null;
        window.__pkGetErr = null;
        const challenge = new Uint8Array(32);
        crypto.getRandomValues(challenge);
        navigator.credentials.get({
          publicKey: { rpId: "localhost", challenge, allowCredentials: [] }
        }).then((c) => { window.__pkGet = c.toJSON(); })
          .catch((e) => { window.__pkGetErr = String(e); });
      })()`);

      await pageCdp.waitFor('!!document.querySelector(".au1-passkey-item-btn")');
      await pageCdp.clickSelector(".au1-passkey-item-btn");
      await pageCdp.waitFor('window.__pkGet !== null || window.__pkGetErr !== null');
      assert.equal(await pageCdp.eval("window.__pkGetErr"), null);
      const asserted = await pageCdp.eval("window.__pkGet");
      assert.equal(asserted.id, created.id, "Assertion credential ID must match created passkey");

      // 3. Independent OpenSSL ECDSA P-256 ASN.1 DER signature verification
      const pubKey = crypto.createPublicKey({ key: fromB64Url(created.response.publicKey), format: "der", type: "spki" });
      const authDataBuf = fromB64Url(asserted.response.authenticatorData);
      const clientDataHash = crypto.createHash("sha256").update(fromB64Url(asserted.response.clientDataJSON)).digest();
      const verified = crypto.verify("sha256", Buffer.concat([authDataBuf, clientDataHash]), pubKey, fromB64Url(asserted.response.signature));
      assert.equal(verified, true, "WebAuthn ECDSA P-256 DER signature must verify independently");
    });

    // ------------------------------------------------------------------------
    // Scenario 5: Live UX Audit at Chrome's 380x600 Popup Viewport (EN & TH)
    // ------------------------------------------------------------------------
    await test("Scenario 5: Live UX layout, overflow, clipped controls & TH i18n audit at 380x600", async () => {
      await popupCdp.send("Page.bringToFront");
      await popupCdp.send("Emulation.setDeviceMetricsOverride", {
        width: 380,
        height: 600,
        deviceScaleFactor: 1,
        mobile: false
      });

      const auditSnapshots = [];
      try {
        for (const lang of ["en", "th"]) {
          await popupCdp.selectOption("#settingLangSelect", lang);
          await popupCdp.waitFor(`document.documentElement.lang === ${JSON.stringify(lang)}`);

          for (const tab of ["vault", "gen", "sync", "settings"]) {
            await popupCdp.clickSelector(`.tab-btn[data-tab="${tab}"]`);
            await popupCdp.waitFor(`document.getElementById("tab" + ${JSON.stringify(tab.charAt(0).toUpperCase() + tab.slice(1))}).style.display === "flex"`);
            await sleep(80);
            auditSnapshots.push(await inspectPopupLayoutAt380x600(popupCdp, `${lang}:tab-${tab}`));
          }

          // New Item Drawer
          await popupCdp.clickSelector('.tab-btn[data-tab="vault"]');
          await popupCdp.clickSelector("#btnNewItem");
          await popupCdp.waitFor('document.getElementById("itemEditDrawer").style.display === "flex"');
          await sleep(80);
          auditSnapshots.push(await inspectPopupLayoutAt380x600(popupCdp, `${lang}:drawer-new`));
          await popupCdp.clickSelector("#btnDrawerBack");
          await popupCdp.waitFor('document.getElementById("itemEditDrawer").style.display === "none"');

          if (lang === "th") {
            // Check TH coverage on Settings tab (Quick Actions & security note)
            await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
            const untranslated = await popupCdp.eval(`({
              lockNow: document.getElementById("btnLockVaultNow")?.innerText?.trim(),
              openWeb: document.getElementById("linkOpenAppSettings")?.innerText?.trim(),
              secNote: document.querySelector("#tabSettings .security-note span")?.innerText?.trim(),
              quickActionsHeading: Array.from(document.querySelectorAll("#tabSettings .settings-section-title")).map(e => e.textContent.trim())
            })`);
            if (untranslated.lockNow === "Lock Vault Immediately" || untranslated.openWeb === "Open Web App & Settings") {
              recordFinding(
                "rough_edge",
                "Localization (TH)",
                "Settings Quick Actions and security footer stay in English when language is Thai",
                `In TH mode, #btnLockVaultNow="${untranslated.lockNow}", #linkOpenAppSettings="${untranslated.openWeb}", and section title="${untranslated.quickActionsHeading.at(-1)}" remain untranslated English.`
              );
            }
          }
        }

        // Check toast when switching #settingLockMode to "pin" in TH while pinConfigured === false
        await popupCdp.selectOption("#settingLangSelect", "th");
        await popupCdp.waitFor('document.documentElement.lang === "th"');
        await popupCdp.clickSelector('.tab-btn[data-tab="settings"]');
        await popupCdp.selectOption("#settingLockMode", "master");
        await sleep(120);
        await popupCdp.selectOption("#settingLockMode", "pin");
        await sleep(200);
        const rawPinErrToast = await popupCdp.eval('document.getElementById("toast")?.textContent?.trim() || ""');
        if (rawPinErrToast === "pin_not_configured") {
          recordFinding(
            "rough_edge",
            "Settings Error Copy",
            "Selecting Quick PIN before setting a PIN displays raw internal error code 'pin_not_configured'",
            `In TH mode, choosing Lock Mode='pin' without a configured PIN toasted "${rawPinErrToast}" instead of a localized message.`
          );
        }

        // Switch back to EN & lock to audit locked views (including Create Account + Recovery Key at 380x600!)
        await popupCdp.selectOption("#settingLangSelect", "en");
        await popupCdp.waitFor('document.documentElement.lang === "en"');
        await popupCdp.clickSelector("#btnQuickLock");
        await popupCdp.waitFor('document.body.classList.contains("vault-locked")');
        await sleep(100);
        auditSnapshots.push(await inspectPopupLayoutAt380x600(popupCdp, "en:locked-default"));

        await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
        await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
        auditSnapshots.push(await inspectPopupLayoutAt380x600(popupCdp, "en:locked-server-switch"));
        await popupCdp.clickSelector("#btnToggleLockedServerSwitch");

        await popupCdp.clickSelector("#btnToggleAuthMode");
        await popupCdp.clickSelector("#popupRegWithRecoveryChk");
        await popupCdp.waitFor('document.getElementById("popupRegRecoverySetup").style.display === "block"');
        await sleep(100);
        const regSnap = await inspectPopupLayoutAt380x600(popupCdp, "en:locked-register-recovery");
        auditSnapshots.push(regSnap);

        await popupCdp.clickSelector("#btnLockedLangToggle");
        await popupCdp.waitFor('document.documentElement.lang === "th"');
        await sleep(80);
        const regSnapTh = await inspectPopupLayoutAt380x600(popupCdp, "th:locked-register-recovery");
        auditSnapshots.push(regSnapTh);

        await popupCdp.clickSelector("#btnToggleLockedServerSwitch");
        await popupCdp.waitFor('document.getElementById("lockedServerSwitchBox").style.display === "block"');
        await sleep(80);
        const regSrvSnapTh = await inspectPopupLayoutAt380x600(popupCdp, "th:locked-register-recovery-server");
        auditSnapshots.push(regSrvSnapTh);

        for (const rSnap of [regSnap, regSnapTh, regSrvSnapTh]) {
          if (rSnap.clippedVertLocked.length > 0 || (rSnap.bodyOverflowY === "hidden" && rSnap.bodyScrollHeight > 600)) {
            recordFinding(
              "bug",
              "Popup Layout (380x600)",
              `body.vault-locked overflow:hidden clips bottom buttons in ${rSnap.view}`,
              `At 380x600 Chrome popup height, ${rSnap.view} bodyScrollHeight=${rSnap.bodyScrollHeight}px, lockedViewHeight=${rSnap.lockedViewHeight}px with body overflowY="${rSnap.bodyOverflowY}", trapping controls below 600px: ${JSON.stringify(rSnap.clippedVertLocked)}.`
            );
          }
        }

        for (const snap of auditSnapshots) {
          if (snap.clippedHoriz.length > 0 || snap.scrollWidth > 380) {
            recordFinding(
              "rough_edge",
              "Popup Horizontal Overflow",
              `Horizontal overflow/clipping in ${snap.view}`,
              `scrollWidth=${snap.scrollWidth}px (limit 380px), clipped=${JSON.stringify(snap.clippedHoriz)}`
            );
          }
          if (snap.scrollableOverflowHoriz.length > 0) {
            recordFinding(
              "rough_edge",
              "Popup Category Pills",
              `Category pill strip clips past 380px without scroll indicator in ${snap.view}`,
              `Horizontally scrollable pills outside 380px viewport: ${JSON.stringify(snap.scrollableOverflowHoriz)}`
            );
          }
          if (snap.truncatedText.length > 0) {
            recordFinding(
              "rough_edge",
              "Popup Text Truncation",
              `Button/link text overflows its box in ${snap.view}`,
              JSON.stringify(snap.truncatedText)
            );
          }
        }
      } finally {
        await popupCdp.send("Emulation.clearDeviceMetricsOverride").catch(() => {});
      }

      console.log("\n  --- Scenario 5 Measured Viewport Metrics (380x600) ---");
      for (const s of auditSnapshots) {
        console.log(
          `    ${s.view}: ${s.scrollWidth}x${s.scrollHeight} (bodyScrollH=${s.bodyScrollHeight}, overflowY=${s.bodyOverflowY}, horizClip=${s.clippedHoriz.length}, pillScrollClip=${s.scrollableOverflowHoriz.length}, lockedVertClip=${s.clippedVertLocked.length}, trunc=${s.truncatedText.length})`
        );
      }
      assert.ok(auditSnapshots.length >= 12, "Expected full EN/TH + locked layout audit coverage");
    });

    assert.deepEqual(browser.swCdp.exceptions, [], `SW uncaught exceptions: ${browser.swCdp.exceptions.join("; ")}`);
    assert.deepEqual(browser.swCdp.consoleErrors, [], `SW console errors: ${browser.swCdp.consoleErrors.join("; ")}`);
  } finally {
    popupCdp?.close();
    pageCdp?.close();
    await browser.cleanup();
    await siteSrv?.close();
    if (suSrv?.proc) suSrv.proc.kill("SIGKILL");
    fs.rmSync(suDir, { recursive: true, force: true });
  }

  console.log(`\n=== Results Summary: ${passed} passed, ${failed} failed (quickLockShowedPinImmediately=${quickLockShowedPinImmediately}) ===`);
  if (uxFindings.length > 0) {
    console.log("\n=== Live UX Findings ===");
    for (const f of uxFindings) {
      console.log(`  [${f.severity.toUpperCase()}] (${f.area}) ${f.title}\n    -> ${f.detail}`);
    }
  }
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
