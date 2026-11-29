#!/usr/bin/env node
/**
 * Au1Password Extension Runtime QA Suite
 * Exercises extension/background.js, extension/popup/popup.js, and extension/scripts/autofill.js
 * inside isolated Node VM contexts with mocked chrome.* APIs, DOM, and controlled fetch.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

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

function createBackgroundHarness() {
  const localStore = {};
  const sessionStore = {};
  let messageListener = null;
  let fetchHandler = async () => {
    throw new Error("Unexpected fetch call");
  };

  let tabsQueryHandler = (_queryInfo, cb) => cb([{ id: 101, url: "https://example.com/login" }]);
  let tabsSendMessageHandler = (_tabId, _msg, cb) => cb({ filled: true });

  const chromeMock = {
    runtime: {
      lastError: null,
      onMessage: {
        addListener(fn) {
          messageListener = fn;
        }
      }
    },
    storage: {
      local: {
        async get(key) {
          return key in localStore ? { [key]: localStore[key] } : {};
        },
        async set(obj) {
          Object.assign(localStore, obj);
        }
      },
      session: {
        async get(key) {
          return key in sessionStore ? { [key]: sessionStore[key] } : {};
        },
        async set(obj) {
          Object.assign(sessionStore, obj);
        },
        async remove(key) {
          delete sessionStore[key];
        }
      }
    },
    tabs: {
      query(info, cb) {
        tabsQueryHandler(info, cb);
      },
      sendMessage(tabId, msg, cb) {
        tabsSendMessageHandler(tabId, msg, cb);
      }
    }
  };

  const mathProxy = Object.create(Math);
  mathProxy.random = () => {
    throw new Error("Math.random() must not be used in background.js");
  };

  const sandbox = {
    chrome: chromeMock,
    fetch: (url, opts) => fetchHandler(url, opts),
    AbortController,
    URL,
    Date,
    Math: mathProxy,
    crypto: webcrypto,
    Uint8Array,
    Array,
    Object,
    String,
    Number,
    Error,
    setTimeout,
    clearTimeout,
    console: {
      log: () => {},
      warn: () => {},
      error: () => {}
    }
  };

  const code = fs.readFileSync(path.join(repoRoot, "extension/background.js"), "utf8");
  vm.runInNewContext(code, sandbox, { filename: "extension/background.js" });
  assert.equal(typeof messageListener, "function", "background.js should register chrome.runtime.onMessage listener");

  function sendMessage(request, sender = { url: "chrome-extension://test-ext/popup.html" }) {
    return new Promise((resolve, reject) => {
      let resolved = false;
      const timer = setTimeout(() => {
        if (!resolved) reject(new Error(`Timed out waiting for sendResponse on action=${request.action}`));
      }, 2000);

      const ret = messageListener(request, sender, (resp) => {
        resolved = true;
        clearTimeout(timer);
        resolve({ resp });
      });
      if (ret !== true) {
        clearTimeout(timer);
        reject(new Error(`onMessage listener must return true for async action=${request.action}`));
      }
    });
  }

  return {
    sandbox,
    chromeMock,
    localStore,
    sessionStore,
    setFetch(fn) {
      fetchHandler = fn;
    },
    setTabsQuery(fn) {
      tabsQueryHandler = fn;
    },
    setTabsSendMessage(fn) {
      tabsSendMessageHandler = fn;
    },
    sendMessage
  };
}

function makeMockElement(tag = "div", id = "") {
  const listeners = {};
  const attrs = {};
  const classes = new Set();
  const children = [];
  const el = {
    tagName: tag.toUpperCase(),
    id,
    type: "",
    value: "",
    checked: false,
    disabled: false,
    textContent: "",
    innerHTML: "",
    href: "",
    title: "",
    dataset: {},
    style: {},
    isConnected: true,
    offsetWidth: 120,
    offsetHeight: 32,
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) classes.add(c);
        else classes.delete(c);
      },
      contains: (c) => classes.has(c)
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return k in attrs ? attrs[k] : null; },
    hasAttribute(k) { return k in attrs; },
    removeAttribute(k) { delete attrs[k]; },
    addEventListener(type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    dispatchEvent(evt) {
      const list = listeners[evt.type] || [];
      for (const fn of list) fn(evt);
      if (typeof el[`on${evt.type}`] === "function") el[`on${evt.type}`](evt);
      return true;
    },
    click(evt = { isTrusted: true }) {
      return el.dispatchEvent({ type: "click", stopPropagation() {}, preventDefault() {}, ...evt });
    },
    appendChild(child) {
      children.push(child);
      return child;
    },
    remove() {},
    focus() {},
    select() {},
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    getBoundingClientRect() {
      return { top: 10, left: 10, right: 200, bottom: 42, width: 190, height: 32 };
    },
    children,
    _listeners: listeners
  };
  return el;
}

function createPopupHarness() {
  const elements = new Map();
  const docListeners = {};
  const openedUrls = [];
  let mathRandomCalls = 0;
  let getRandomValuesCalls = 0;
  let runtimeLastError = null;
  let sendMessageResponder = (_msg, cb) => {
    if (cb) cb({ success: false });
  };

  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeMockElement("div", id));
    return elements.get(id);
  };

  const bodyEl = makeMockElement("body");
  const documentMock = {
    body: bodyEl,
    activeElement: null,
    readyState: "complete",
    getElementById: getEl,
    createElement: (tag) => makeMockElement(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    }
  };

  const mathProxy = Object.create(Math);
  mathProxy.random = () => {
    mathRandomCalls += 1;
    throw new Error("Math.random() is forbidden in popup.js");
  };

  const cryptoProxy = {
    getRandomValues(arr) {
      getRandomValuesCalls += 1;
      return webcrypto.getRandomValues(arr);
    },
    subtle: webcrypto.subtle
  };

  const windowMock = {
    location: { search: "" },
    chrome: {
      runtime: {
        get lastError() {
          return runtimeLastError;
        },
        sendMessage(msg, cb) {
          sendMessageResponder(msg, cb);
        }
      },
      storage: {
        local: {
          get(_k, cb) { if (cb) cb({}); },
          set() {}
        }
      },
      tabs: {
        query(_q, cb) { if (cb) cb([]); }
      }
    },
    open(url, target, features) {
      openedUrls.push({ url, target, features });
    },
    addEventListener() {},
    updateAccountUI: null
  };

  const sandbox = {
    window: windowMock,
    document: documentMock,
    chrome: windowMock.chrome,
    crypto: cryptoProxy,
    Math: mathProxy,
    URL,
    URLSearchParams,
    Date,
    Uint32Array,
    Uint8Array,
    ArrayBuffer,
    DataView,
    Set,
    Array,
    Object,
    String,
    Number,
    RangeError,
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    navigator: { clipboard: { writeText: async () => {} } },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };
  sandbox.self = sandbox;

  const code = fs.readFileSync(path.join(repoRoot, "extension/popup/popup.js"), "utf8");
  vm.runInNewContext(code, sandbox, { filename: "extension/popup/popup.js" });

  // Trigger DOMContentLoaded to attach UI event listeners
  for (const fn of docListeners["DOMContentLoaded"] || []) {
    fn();
  }

  return {
    sandbox,
    getEl,
    openedUrls,
    setRuntimeLastError(err) { runtimeLastError = err; },
    setSendMessageResponder(fn) { sendMessageResponder = fn; },
    getMathRandomCalls: () => mathRandomCalls,
    getRandomValuesCalls: () => getRandomValuesCalls
  };
}

function createAutofillHarness({ origin = "http://localhost:8765", href = "http://localhost:8765/login" } = {}) {
  const byId = new Map();
  const appendedToBody = [];
  const sentMessages = [];
  let runtimeLastError = null;
  let sendMessageResponder = (_msg, cb) => cb({ success: true });
  let onMessageListener = null;
  let querySelectorAllImpl = () => [];

  const bodyEl = {
    appendChild(el) {
      appendedToBody.push(el);
      if (el.id) byId.set(el.id, el);
      // Extract nested button ids from banner HTML for testing
      if (typeof el.innerHTML === "string" && el.innerHTML.includes("btnConfirmAu1Save")) {
        const confirmBtn = makeMockElement("button", "btnConfirmAu1Save");
        const dismissBtn = makeMockElement("button", "btnDismissAu1Save");
        const ignoreBtn = makeMockElement("button", "btnIgnoreAu1Save");
        byId.set("btnConfirmAu1Save", confirmBtn);
        byId.set("btnDismissAu1Save", dismissBtn);
        byId.set("btnIgnoreAu1Save", ignoreBtn);
      }
      return el;
    }
  };

  const documentMock = {
    readyState: "complete",
    body: bodyEl,
    createElement: (tag) => makeMockElement(tag),
    getElementById: (id) => byId.get(id) || null,
    querySelector: () => null,
    querySelectorAll: (sel) => querySelectorAllImpl(sel),
    addEventListener() {}
  };

  const windowMock = {
    location: {
      hostname: new URL(href).hostname,
      port: new URL(href).port,
      protocol: new URL(href).protocol,
      origin,
      href
    },
    chrome: null,
    addEventListener() {},
    getComputedStyle: () => ({ display: "block", visibility: "visible", pointerEvents: "auto", opacity: "1" })
  };
  windowMock.self = windowMock;
  windowMock.top = windowMock;

  const chromeMock = {
    runtime: {
      id: "test-extension-id",
      get lastError() {
        return runtimeLastError;
      },
      onMessage: {
        addListener(fn) {
          onMessageListener = fn;
        }
      },
      sendMessage(msg, cb) {
        sentMessages.push(msg);
        sendMessageResponder(msg, cb);
      }
    }
  };
  windowMock.chrome = chromeMock;

  const sandbox = {
    window: windowMock,
    document: documentMock,
    chrome: chromeMock,
    crypto: webcrypto,
    URL,
    Date,
    Math,
    Event: class Event { constructor(type) { this.type = type; } },
    Set,
    MutationObserver: class MutationObserver { observe() {} },
    requestAnimationFrame: () => 1,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: { clipboard: { writeText: async () => {} } },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };

  const code = fs.readFileSync(path.join(repoRoot, "extension/scripts/autofill.js"), "utf8");
  // Expose internal functions for direct runtime verification
  const wrapped = code.replace(/\}\)\(\);\s*$/, "  window.__testExports = { showSmartSaveBanner, toggleDropdown, showInlineToast };\n})();");
  vm.runInNewContext(wrapped, sandbox, { filename: "extension/scripts/autofill.js" });

  return {
    exports: windowMock.__testExports,
    byId,
    appendedToBody,
    sentMessages,
    getOnMessageListener: () => onMessageListener,
    setQuerySelectorAll(fn) { querySelectorAllImpl = fn; },
    setRuntimeLastError(err) { runtimeLastError = err; },
    setSendMessageResponder(fn) { sendMessageResponder = fn; }
  };
}

async function main() {
  console.log("\n=== Extension Runtime QA Suite (Node VM) ===");

  await test("background: fetchWithTimeout completes real/mocked fetch without recursion", async () => {
    const bg = createBackgroundHarness();
    let seenSignal = null;
    bg.setFetch(async (url, opts) => {
      seenSignal = opts.signal;
      return {
        ok: true,
        status: 200,
        json: async () => ({ unlocked: false })
      };
    });

    const res = await bg.sandbox.fetchWithTimeout("https://au1password.onrender.com/api/vault/status", { headers: { X: "1" } }, 1000);
    assert.equal(res.status, 200);
    assert.ok(seenSignal instanceof AbortSignal, "fetchWithTimeout must forward AbortController signal to fetch");
  });

  await test("background: fetchWithTimeout aborts cleanly on timeout without stack overflow", async () => {
    const bg = createBackgroundHarness();
    bg.setFetch((_url, opts) => new Promise((_resolve, reject) => {
      opts.signal.addEventListener("abort", () => {
        const err = new Error("Aborted");
        err.name = "AbortError";
        reject(err);
      });
    }));

    await assert.rejects(
      bg.sandbox.fetchWithTimeout("https://au1password.onrender.com/slow", {}, 15),
      /Connection timed out/
    );
  });

  await test("background: setServerUrl allows https and loopback http only, rejects credentials/query/hash/authority-less", async () => {
    const bg = createBackgroundHarness();

    for (const [inputUrl, expectedUrl] of [
      ["https://vault.example.com/", "https://vault.example.com"],
      ["https://vault.example.com/api/", "https://vault.example.com/api"],
      ["http://localhost:8765/", "http://localhost:8765"],
      ["http://127.0.0.1:8765", "http://127.0.0.1:8765"],
      ["http://[::1]:8765", "http://[::1]:8765"]
    ]) {
      const { resp } = await bg.sendMessage({ action: "setServerUrl", serverUrl: inputUrl });
      assert.equal(resp.success, true, `Expected valid serverUrl to succeed: ${inputUrl}`);
      assert.equal(resp.serverUrl, expectedUrl);
    }

    for (const invalidUrl of [
      "http://example.com:8765",
      "http://evil.localhost.attacker.com",
      "https://user:pass@vault.example.com",
      "https://vault.example.com?token=1",
      "https://vault.example.com?",
      "https://vault.example.com#frag",
      "https://vault.example.com#",
      "https:example.com",
      "http:localhost:8765",
      "//vault.example.com",
      "ftp://files.example.com",
      "javascript:alert(1)",
      "not-a-valid-url",
      ""
    ]) {
      const { resp } = await bg.sendMessage({ action: "setServerUrl", serverUrl: invalidUrl });
      assert.equal(resp.success, false, `Expected invalid serverUrl to be rejected: ${invalidUrl}`);
      assert.ok(resp.error, `Expected error message for ${invalidUrl}`);
    }
  });

  await test("background: getStatus, unlock, verify2fa, and lock manage session token", async () => {
    const bg = createBackgroundHarness();
    bg.setFetch(async (url, opts) => {
      if (url.endsWith("/api/vault/status")) {
        return { ok: true, status: 200, json: async () => ({ unlocked: true, session_token: "tok_status" }) };
      }
      if (url.endsWith("/api/vault/unlock")) {
        const body = JSON.parse(opts.body);
        if (body.password === "need2fa") {
          return { ok: true, status: 200, json: async () => ({ requires_2fa: true, temp_token: "tmp_123", username: body.username }) };
        }
        return { ok: true, status: 200, json: async () => ({ unlocked: true, token: "tok_unlock" }) };
      }
      if (url.endsWith("/api/auth/2fa/verify")) {
        return { ok: true, status: 200, json: async () => ({ unlocked: true, token: "tok_2fa" }) };
      }
      if (url.endsWith("/api/vault/lock")) {
        return { ok: true, status: 200, json: async () => ({ locked: true }) };
      }
      throw new Error(`Unexpected url: ${url}`);
    });

    const st = (await bg.sendMessage({ action: "getStatus" })).resp;
    assert.equal(st.success, true);
    assert.equal(bg.sessionStore.vaultSessionToken, "tok_status");

    const ul2fa = (await bg.sendMessage({ action: "unlock", username: "alice", password: "need2fa" })).resp;
    assert.equal(ul2fa.success, true);
    assert.equal(ul2fa.requires_2fa, true);
    assert.equal(ul2fa.temp_token, "tmp_123");

    const v2fa = (await bg.sendMessage({ action: "verify2fa", temp_token: "tmp_123", totp_code: "123456" })).resp;
    assert.equal(v2fa.success, true);
    assert.equal(bg.sessionStore.vaultSessionToken, "tok_2fa");

    const ul = (await bg.sendMessage({ action: "unlock", username: "alice", password: "pw" })).resp;
    assert.equal(ul.success, true);
    assert.equal(bg.sessionStore.vaultSessionToken, "tok_unlock");

    const lk = (await bg.sendMessage({ action: "lock" })).resp;
    assert.equal(lk.success, true);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
  });

  await test("background: getItems, saveItem, and deleteItem work without Math.random and handle 401", async () => {
    const bg = createBackgroundHarness();
    bg.sessionStore.vaultSessionToken = "tok_live";
    let vaultItems = [{ id: "item_1", title: "GH", url: "https://github.com", username: "u1", password: "p1" }];
    let return401 = false;

    bg.setFetch(async (url, opts) => {
      if (return401) {
        return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
      }
      assert.equal(opts.headers["Authorization"], "Bearer tok_live");
      assert.equal(opts.headers["X-Vault-Token"], "tok_live");
      if (url.endsWith("/api/vault/items")) {
        return { ok: true, status: 200, json: async () => ({ items: vaultItems }) };
      }
      if (url.endsWith("/api/vault/save")) {
        const parsed = JSON.parse(opts.body);
        vaultItems = parsed.items;
        return { ok: true, status: 200, json: async () => ({ saved: true, count: vaultItems.length }) };
      }
      throw new Error(`Unexpected url: ${url}`);
    });

    const itemsRes = (await bg.sendMessage({ action: "getItems" })).resp;
    assert.equal(itemsRes.success, true);
    assert.equal(itemsRes.items.length, 1);

    const saveRes = (await bg.sendMessage({
      action: "saveItem",
      item: { title: "NewSite", url: "https://newsite.com", username: "bob", password: "secret" }
    })).resp;
    assert.equal(saveRes.success, true);
    assert.equal(vaultItems.length, 2);
    assert.match(vaultItems[1].id, /^item_\d+_[0-9a-f]{12}$/);

    const softDel = (await bg.sendMessage({ action: "deleteItem", id: "item_1", permanent: false })).resp;
    assert.equal(softDel.success, true);
    assert.equal(vaultItems[0].trashed, true);

    const permDel = (await bg.sendMessage({ action: "deleteItem", id: "item_1", permanent: true })).resp;
    assert.equal(permDel.success, true);
    assert.equal(vaultItems.length, 1);

    return401 = true;
    const expiredRes = (await bg.sendMessage({ action: "getItems" })).resp;
    assert.equal(expiredRes.success, false);
    assert.match(expiredRes.error, /expired/i);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
  });

  await test("background: getLoginsForHost and inspectLoginSubmit enforce sender.tab.url origin", async () => {
    const bg = createBackgroundHarness();
    const vaultItems = [
      { id: "b1", title: "Bank", url: "https://bank.com/login", username: "alice", password: "oldPassword!" }
    ];
    bg.setFetch(async () => ({ ok: true, status: 200, json: async () => ({ items: vaultItems }) }));

    // Cross-origin spoofing in getLoginsForHost
    const spoofedGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { tab: { url: "https://evil.com/phish" } }
    )).resp;
    assert.equal(spoofedGet.success, false);
    assert.match(spoofedGet.error, /Security violation/i);

    // Web iframe inside an extension tab must NOT be treated as extension-internal
    const extIframeSpoof = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { url: "https://evil.com/embed", tab: { url: "chrome-extension://test-ext/popup.html" } }
    )).resp;
    assert.equal(extIframeSpoof.success, false);
    assert.match(extIframeSpoof.error, /Frame origin mismatch/i);

    // Cross-origin web iframe inside a legitimate web tab must be rejected
    const webIframeSpoof = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { url: "https://evil.com/iframe", tab: { url: "https://bank.com/login" } }
    )).resp;
    assert.equal(webIframeSpoof.success, false);
    assert.match(webIframeSpoof.error, /Frame origin mismatch/i);

    // Missing sender.tab.url for non-extension caller must be rejected in getLoginsForHost
    const missingTabGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      {}
    )).resp;
    assert.equal(missingTabGet.success, false);
    assert.match(missingTabGet.error, /Missing sender tab URL/i);

    // Valid getLoginsForHost
    const validGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { url: "https://app.bank.com/signin", tab: { url: "https://app.bank.com/signin" } }
    )).resp;
    assert.equal(validGet.success, true);
    assert.equal(validGet.matched.length, 1);

    // Cross-origin spoofing in inspectLoginSubmit
    const spoofedSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { host: "bank.com", username: "alice", password: "pw" } },
      { tab: { url: "https://evil.com/phish" } }
    )).resp;
    assert.equal(spoofedSubmit.success, false);
    assert.match(spoofedSubmit.error, /Security violation/i);

    // Missing tab URL from non-extension caller rejected
    const missingTabSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { host: "bank.com", username: "alice", password: "pw" } },
      {}
    )).resp;
    assert.equal(missingTabSubmit.success, false);

    // Valid inspectLoginSubmit derives host from sender.tab.url even if creds.host omitted
    const updateSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { username: "alice", password: "newPassword!" } },
      { tab: { url: "https://login.bank.com/auth" } }
    )).resp;
    assert.equal(updateSubmit.success, true);
    assert.equal(updateSubmit.suggestion.actionType, "update");
    assert.equal(updateSubmit.suggestion.host, "login.bank.com");

    // New site suggestion uses tab host
    const newSiteSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { host: "freshsite.org", username: "bob", password: "pw1" } },
      { tab: { url: "https://freshsite.org/signup" } }
    )).resp;
    assert.equal(newSiteSubmit.success, true);
    assert.equal(newSiteSubmit.suggestion.actionType, "new");
    assert.equal(newSiteSubmit.suggestion.host, "freshsite.org");
  });

  await test("background: autofill responds asynchronously and propagates errors & content script result", async () => {
    const bg = createBackgroundHarness();

    // 1. Success async path (deferred callback)
    bg.setTabsQuery((_q, cb) => setTimeout(() => cb([{ id: 42 }]), 10));
    bg.setTabsSendMessage((tabId, msg, cb) => {
      assert.equal(tabId, 42);
      assert.equal(msg.action, "fillCredentials");
      setTimeout(() => cb({ filled: true }), 10);
    });
    const okRes = await bg.sendMessage({ action: "autofill", username: "u", password: "p", totp: "" });
    assert.equal(okRes.resp.success, true);
    assert.equal(okRes.resp.data.filled, true);

    // 2. chrome.runtime.lastError in tabs.sendMessage
    bg.setTabsSendMessage((_tabId, _msg, cb) => {
      bg.chromeMock.runtime.lastError = { message: "Could not establish connection. Receiving end does not exist." };
      cb(undefined);
      bg.chromeMock.runtime.lastError = null;
    });
    const errRes = await bg.sendMessage({ action: "autofill", username: "u", password: "p" });
    assert.equal(errRes.resp.success, false);
    assert.match(errRes.resp.error, /Receiving end does not exist/);

    // 3. No active tab
    bg.setTabsQuery((_q, cb) => cb([]));
    const noTabRes = await bg.sendMessage({ action: "autofill", username: "u", password: "p" });
    assert.equal(noTabRes.resp.success, false);
    assert.match(noTabRes.resp.error, /No active tab/i);
  });

  await test("popup: password/PIN/mnemonic generation uses crypto.getRandomValues (zero Math.random)", async () => {
    const pop = createPopupHarness();
    const beforeCrypto = pop.getRandomValuesCalls();

    for (let i = 0; i < 30; i++) {
      const pw = pop.sandbox.generateStandardPassword(20, true, true, true, true);
      assert.equal(pw.length, 20);
      assert.match(pw, /[a-z]/);
      assert.match(pw, /[A-Z]/);
      assert.match(pw, /[0-9]/);
      assert.match(pw, /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/);

      const pin = pop.sandbox.generatePin(6);
      assert.match(pin, /^\d{6}$/);

      const thai = pop.sandbox.generateThaiMnemonicCode(true, true);
      assert.ok(thai.code.endsWith("#"));
    }

    const id = pop.sandbox.generateItemId();
    assert.match(id, /^item_\d+_[0-9a-f]{12}$/);

    assert.throws(() => pop.sandbox.cryptoRandInt(0), RangeError);
    assert.throws(() => pop.sandbox.cryptoRandInt(-1), RangeError);
    assert.throws(() => pop.sandbox.cryptoRandInt(0x100000001), RangeError);

    assert.equal(pop.getMathRandomCalls(), 0);
    assert.ok(pop.getRandomValuesCalls() > beforeCrypto, "Expected crypto.getRandomValues to be called");
  });

  await test("popup: autofillCredentials handles lastError and {success:false} without showing success toast", async () => {
    const pop = createPopupHarness();
    const toastEl = pop.getEl("toast");

    pop.setRuntimeLastError({ message: "Receiving end does not exist" });
    pop.setSendMessageResponder((_msg, cb) => cb(undefined));
    pop.sandbox.autofillCredentials("alice", "pw", "");
    assert.equal(toastEl.textContent, "Receiving end does not exist");
    assert.equal(toastEl.classList.contains("toast-error"), true);

    pop.setRuntimeLastError(null);
    pop.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "No login fields found on page" }));
    pop.sandbox.autofillCredentials("alice", "pw", "");
    assert.equal(toastEl.textContent, "No login fields found on page");
    assert.equal(toastEl.classList.contains("toast-error"), true);

    pop.setSendMessageResponder((_msg, cb) => cb({ success: true }));
    pop.sandbox.autofillCredentials("alice", "pw", "");
    assert.equal(toastEl.textContent, "Autofilled login credentials!");
    assert.equal(toastEl.classList.contains("toast-error"), false);
  });

  await test("popup: btnPresetCloud and btnPresetLocal guard against runtime error and failure response", async () => {
    const pop = createPopupHarness();
    const toastEl = pop.getEl("toast");
    const serverLabel = pop.getEl("currentServerLabel");
    serverLabel.textContent = "https://initial.example.com";

    pop.setRuntimeLastError({ message: "Background unavailable" });
    pop.setSendMessageResponder((_msg, cb) => cb(undefined));
    pop.getEl("btnPresetCloud").click();
    assert.equal(toastEl.textContent, "Background unavailable");
    assert.equal(toastEl.classList.contains("toast-error"), true);
    assert.equal(serverLabel.textContent, "https://initial.example.com");

    pop.setRuntimeLastError(null);
    pop.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "Rejected URL" }));
    pop.getEl("btnPresetLocal").click();
    assert.equal(toastEl.textContent, "Rejected URL");
    assert.equal(toastEl.classList.contains("toast-error"), true);
    assert.equal(serverLabel.textContent, "https://initial.example.com");

    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "setServerUrl") return cb({ success: true, serverUrl: msg.serverUrl });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: false } });
      return cb({ success: false });
    });
    pop.getEl("btnPresetLocal").click();
    assert.equal(serverLabel.textContent, "http://127.0.0.1:8765");
    assert.equal(toastEl.classList.contains("toast-error"), false);
  });

  await test("popup: btnOpenEditUrl validates http/https, handles host:port, and popup.html uses noopener", async () => {
    const pop = createPopupHarness();
    const editUrlEl = pop.getEl("editUrl");
    const openBtn = pop.getEl("btnOpenEditUrl");

    editUrlEl.value = "javascript:alert(1)";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 0);

    editUrlEl.value = "file:///etc/passwd";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 0);

    editUrlEl.value = "data:text/html,<script>alert(1)</script>";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 0);

    editUrlEl.value = "http://127.0.0.1:8765/vault";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 1);
    assert.equal(pop.openedUrls[0].url, "http://127.0.0.1:8765/vault");
    assert.equal(pop.openedUrls[0].target, "_blank");
    assert.equal(pop.openedUrls[0].features, "noopener,noreferrer");

    editUrlEl.value = "github.com/login";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 2);
    assert.equal(pop.openedUrls[1].url, "https://github.com/login");
    assert.equal(pop.openedUrls[1].features, "noopener,noreferrer");

    editUrlEl.value = "localhost:8765/login";
    openBtn.click();
    assert.equal(pop.openedUrls.length, 3);
    assert.equal(pop.openedUrls[2].url, "https://localhost:8765/login");
    assert.equal(pop.openedUrls[2].features, "noopener,noreferrer");

    const popupHtml = fs.readFileSync(path.join(repoRoot, "extension/popup/popup.html"), "utf8");
    assert.match(popupHtml, /id="linkOpenApp"[^>]*rel="noopener noreferrer"|rel="noopener noreferrer"[^>]*id="linkOpenApp"/);
    assert.match(popupHtml, /id="linkOpenAppSettings"[^>]*rel="noopener noreferrer"|rel="noopener noreferrer"[^>]*id="linkOpenAppSettings"/);
  });

  await test("autofill: single showInlineToast, isTrusted save check, origin URL, lastError, fillCredentials, and nativeCryptoRand", async () => {
    const afSource = fs.readFileSync(path.join(repoRoot, "extension/scripts/autofill.js"), "utf8");
    const toastDecls = afSource.match(/function\s+showInlineToast\s*\(/g) || [];
    assert.equal(toastDecls.length, 1, "autofill.js must declare showInlineToast exactly once");
    assert.match(afSource, /const maxUint32 = 0x100000000;/);
    assert.doesNotMatch(afSource, /const maxUint32 = 0xFFFFFFFF;/);

    const af = createAutofillHarness({ origin: "http://localhost:3000", href: "http://localhost:3000/login" });
    af.exports.showSmartSaveBanner({
      actionType: "new",
      host: "localhost",
      username: "alice",
      password: "secret",
      title: "Localhost"
    });

    const confirmBtn = af.byId.get("btnConfirmAu1Save");
    assert.ok(confirmBtn, "Confirm save button should exist");

    // Untrusted synthetic click must be ignored
    confirmBtn.click({ isTrusted: false });
    assert.equal(af.sentMessages.length, 0, "Untrusted click must not trigger saveItem");

    // Trusted click with failed save response shows error toast and does not show saved state
    af.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "Vault locked" }));
    confirmBtn.click({ isTrusted: true });
    assert.equal(af.sentMessages.length, 1);
    assert.equal(af.sentMessages[0].item.url, "http://localhost:3000");
    const errToast = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(errToast.innerHTML, /Save failed: Vault locked/);

    // Trusted click with success shows saved confirmation
    af.setSendMessageResponder((_msg, cb) => cb({ success: true }));
    confirmBtn.click({ isTrusted: true });
    assert.equal(af.sentMessages.length, 2);
    const okToast = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(okToast.innerHTML, /Password Saved to Au1Password!/);

    // toggleDropdown handles chrome.runtime.lastError cleanly
    af.setRuntimeLastError({ message: "Service worker inactive" });
    af.setSendMessageResponder((_msg, cb) => cb(undefined));
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
    const dd = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(dd.innerHTML, /Service worker inactive/);

    // toggleDropdown surfaces escaped res.error when !lastError && res?.error
    af.setRuntimeLastError(null);
    af.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "Host mismatch <script>" }));
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div")); // closes previous dropdown
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div")); // opens new dropdown
    const ddErr = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(ddErr.innerHTML, /Host mismatch &lt;script&gt;/);

    // fillCredentials returns { filled: false, error } when no login fields exist on page
    const msgListener = af.getOnMessageListener();
    assert.equal(typeof msgListener, "function");
    af.setQuerySelectorAll(() => []);
    const emptyFillResp = await new Promise((resolve) => {
      const ret = msgListener({ action: "fillCredentials", username: "a", password: "b" }, {}, resolve);
      assert.equal(ret, true);
    });
    assert.equal(emptyFillResp.filled, false);
    assert.match(emptyFillResp.error, /No login fields found on page/);

    // fillCredentials returns { filled: true } when a visible password field exists
    const passEl = makeMockElement("input");
    passEl.type = "password";
    af.setQuerySelectorAll((sel) => (sel.includes("password") ? [passEl] : []));
    const okFillResp = await new Promise((resolve) => {
      const ret = msgListener({ action: "fillCredentials", username: "a", password: "secret_pw" }, {}, resolve);
      assert.equal(ret, true);
    });
    assert.equal(okFillResp.filled, true);
    assert.equal(passEl.value, "secret_pw");
  });

  console.log(`\nExtension Runtime QA Summary: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
