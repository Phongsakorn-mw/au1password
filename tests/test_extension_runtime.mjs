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

function makeStorageArea(backingStore) {
  return {
    async get(keys) {
      if (keys === null || keys === undefined) {
        return { ...backingStore };
      }
      if (typeof keys === "string") {
        return keys in backingStore ? { [keys]: backingStore[keys] } : {};
      }
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) {
          if (k in backingStore) out[k] = backingStore[k];
        }
        return out;
      }
      const out = {};
      for (const [k, defVal] of Object.entries(keys)) {
        out[k] = k in backingStore ? backingStore[k] : defVal;
      }
      return out;
    },
    async set(obj) {
      Object.assign(backingStore, obj);
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        delete backingStore[k];
      }
    },
    async clear() {
      for (const k of Object.keys(backingStore)) {
        delete backingStore[k];
      }
    }
  };
}

function createBackgroundHarness({
  localStore = {},
  sessionStore = {}
} = {}) {
  let messageListener = null;
  let startupListener = null;
  let alarmListener = null;
  const alarmsCreated = [];
  const alarmsCleared = [];
  const badgeUpdates = [];
  const accessLevels = [];

  let fetchHandler = async () => {
    throw new Error("Unexpected fetch call");
  };

  let tabsQueryHandler = (_queryInfo, cb) => cb([{ id: 101, url: "https://example.com/login" }]);
  let tabsSendMessageHandler = (_tabId, _msg, cb) => cb({ filled: true });
  let tabsGetHandler = (tabId, cb) => cb({ id: tabId, url: "https://example.com/login", windowId: 1 });
  let tabUpdatedListener = null;
  let tabRemovedListener = null;
  let windowRemovedListener = null;
  let openPopupHandler = async () => {};
  let windowsUpdateCalls = [];
  let windowsCreateCalls = [];
  let windowsRemoveCalls = [];
  let windowsMap = new Map();
  let nextWindowId = 900;

  const sessionArea = makeStorageArea(sessionStore);
  sessionArea.setAccessLevel = async (opts) => {
    accessLevels.push(opts);
  };

  const chromeMock = {
    runtime: {
      id: "test-extension-id",
      lastError: null,
      getURL(rel) {
        return `chrome-extension://test-extension-id/${String(rel || "").replace(/^\/+/, "")}`;
      },
      onMessage: {
        addListener(fn) {
          messageListener = fn;
        }
      },
      onStartup: {
        addListener(fn) {
          startupListener = fn;
        }
      }
    },
    action: {
      setBadgeText(details) {
        badgeUpdates.push(details);
      },
      openPopup(opts) {
        return openPopupHandler(opts);
      }
    },
    alarms: {
      create(name, info) {
        alarmsCreated.push({ name, info });
      },
      clear(name) {
        alarmsCleared.push(name);
        return Promise.resolve(true);
      },
      onAlarm: {
        addListener(fn) {
          alarmListener = fn;
        }
      }
    },
    storage: {
      local: makeStorageArea(localStore),
      session: sessionArea
    },
    tabs: {
      query(info, cb) {
        tabsQueryHandler(info, cb);
      },
      get(tabId, cb) {
        if (typeof cb === "function") {
          tabsGetHandler(tabId, cb);
          return;
        }
        return new Promise((resolve) => tabsGetHandler(tabId, resolve));
      },
      sendMessage(tabId, msg, cb) {
        tabsSendMessageHandler(tabId, msg, cb);
      },
      onUpdated: {
        addListener(fn) {
          tabUpdatedListener = fn;
        }
      },
      onRemoved: {
        addListener(fn) {
          tabRemovedListener = fn;
        }
      }
    },
    windows: {
      async update(winId, info) {
        windowsUpdateCalls.push({ winId, info });
        return { id: winId, ...info };
      },
      async get(winId) {
        if (!windowsMap.has(winId)) throw new Error("No window with id");
        return windowsMap.get(winId);
      },
      async create(opts) {
        const win = { id: nextWindowId++, ...opts };
        windowsMap.set(win.id, win);
        windowsCreateCalls.push(win);
        return win;
      },
      async remove(winId) {
        windowsMap.delete(winId);
        windowsRemoveCalls.push(winId);
      },
      onRemoved: {
        addListener(fn) {
          windowRemovedListener = fn;
        }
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
    TextEncoder,
    TextDecoder,
    btoa,
    atob,
    ArrayBuffer,
    Uint8Array,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Set,
    JSON,
    Promise,
    Error,
    TypeError,
    RangeError,
    RegExp,
    setTimeout,
    clearTimeout,
    importScripts(relPath) {
      const resolved = path.join(repoRoot, "extension", relPath);
      const src = fs.readFileSync(resolved, "utf8");
      vm.runInContext(src, sandbox, { filename: `extension/${relPath}` });
    },
    console: {
      log: () => {},
      warn: () => {},
      error: () => {}
    }
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  const cryptoCode = fs.readFileSync(path.join(repoRoot, "extension/scripts/crypto.js"), "utf8");
  vm.runInNewContext(cryptoCode, sandbox, { filename: "extension/scripts/crypto.js" });

  const bgCode = fs.readFileSync(path.join(repoRoot, "extension/background.js"), "utf8");
  vm.runInContext(bgCode, sandbox, { filename: "extension/background.js" });
  assert.equal(typeof messageListener, "function", "background.js should register chrome.runtime.onMessage listener");

  function sendMessage(request, sender = {
    id: chromeMock.runtime.id,
    url: `chrome-extension://${chromeMock.runtime.id}/popup/popup.html`
  }) {
    return new Promise((resolve, reject) => {
      let resolved = false;
      const timer = setTimeout(() => {
        if (!resolved) reject(new Error(`Timed out waiting for sendResponse on action=${request.action}`));
      }, 5000);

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
    alarmsCreated,
    alarmsCleared,
    badgeUpdates,
    accessLevels,
    windowsUpdateCalls,
    windowsCreateCalls,
    windowsRemoveCalls,
    triggerAlarm: async (name = "au1_auto_lock") => {
      assert.equal(typeof alarmListener, "function", "background.js must register chrome.alarms.onAlarm listener");
      alarmListener({ name });
      await new Promise(r => setTimeout(r, 25));
    },
    triggerStartup: async () => {
      assert.equal(typeof startupListener, "function", "background.js must register chrome.runtime.onStartup listener");
      startupListener();
      await new Promise(r => setTimeout(r, 25));
    },
    triggerTabUpdated: async (tabId, changeInfo, tab) => {
      if (typeof tabUpdatedListener === "function") {
        tabUpdatedListener(tabId, changeInfo, tab);
        await new Promise(r => setTimeout(r, 25));
      }
    },
    triggerTabRemoved: async (tabId) => {
      if (typeof tabRemovedListener === "function") {
        tabRemovedListener(tabId);
        await new Promise(r => setTimeout(r, 25));
      }
    },
    triggerWindowRemoved: async (winId) => {
      windowsMap.delete(winId);
      if (typeof windowRemovedListener === "function") {
        windowRemovedListener(winId);
        await new Promise(r => setTimeout(r, 25));
      }
    },
    setFetch(fn) {
      fetchHandler = fn;
    },
    setTabsQuery(fn) {
      tabsQueryHandler = fn;
    },
    setTabsGet(fn) {
      tabsGetHandler = fn;
    },
    setTabsSendMessage(fn) {
      tabsSendMessageHandler = fn;
    },
    setOpenPopup(fn) {
      openPopupHandler = fn;
    },
    sendMessage
  };
}

function makeMockElement(tag = "div", id = "") {
  const listeners = {};
  const attrs = {};
  const classes = new Set();
  const children = [];
  let innerHTML = "";
  const el = {
    tagName: tag.toUpperCase(),
    id,
    type: "",
    value: "",
    checked: false,
    disabled: false,
    textContent: "",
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
  Object.defineProperty(el, "innerHTML", {
    get() { return innerHTML; },
    set(value) {
      innerHTML = String(value);
      children.length = 0;
    }
  });
  return el;
}

function createPopupHarness({
  localStorageInitial = {},
  locationSearch = "",
  tabsGetHandler = null
} = {}) {
  const elements = new Map();
  const docListeners = {};
  const openedUrls = [];
  const clipboardWrites = [];
  const localData = { ...localStorageInitial };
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

  const winListeners = {};
  const windowMock = {
    location: { search: locationSearch },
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
          get(k, cb) {
            if (cb) {
              if (typeof k === "string") cb(k in localData ? { [k]: localData[k] } : {});
              else cb({ ...localData });
            }
          },
          set(obj) { Object.assign(localData, obj); }
        }
      },
      tabs: {
        query(_q, cb) { if (cb) cb([]); },
        get(tabId, cb) {
          if (tabsGetHandler) return tabsGetHandler(tabId, cb);
          if (cb) cb(null);
        }
      }
    },
    open(url, target, features) {
      openedUrls.push({ url, target, features });
    },
    addEventListener(type, fn) {
      if (!winListeners[type]) winListeners[type] = [];
      winListeners[type].push(fn);
    },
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
    Boolean,
    RegExp,
    RangeError,
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    navigator: { clipboard: { writeText: async (value) => { clipboardWrites.push(value); } } },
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
    bodyEl,
    openedUrls,
    clipboardWrites,
    localData,
    dispatchWindowEvent(type) {
      for (const fn of winListeners[type] || []) fn({ type });
    },
    setRuntimeLastError(err) { runtimeLastError = err; },
    setSendMessageResponder(fn) { sendMessageResponder = fn; },
    getMathRandomCalls: () => mathRandomCalls,
    getRandomValuesCalls: () => getRandomValuesCalls
  };
}

function createAutofillHarness({ origin = "http://localhost:8765", href = "http://localhost:8765/login", hostname = null } = {}) {
  const byId = new Map();
  const appendedToBody = [];
  const sentMessages = [];
  const docListeners = {};
  const winListeners = {};
  let runtimeLastError = null;
  let sendMessageResponder = (_msg, cb) => cb({ success: true });
  let onMessageListener = null;
  let querySelectorAllImpl = () => [];
  let querySelectorImpl = () => null;
  const clipboardWrites = [];
  const storageData = {};
  const storageListeners = [];

  const indexBannerButtons = (el) => {
    if (typeof el.innerHTML === "string" && el.innerHTML.includes("btnConfirmAu1Save")) {
      byId.set("btnConfirmAu1Save", makeMockElement("button", "btnConfirmAu1Save"));
      byId.set("btnDismissAu1Save", makeMockElement("button", "btnDismissAu1Save"));
      byId.set("btnIgnoreAu1Save", makeMockElement("button", "btnIgnoreAu1Save"));
      byId.set("au1SaveLockedRow", makeMockElement("div", "au1SaveLockedRow"));
      byId.set("btnUnlockAu1Save", makeMockElement("button", "btnUnlockAu1Save"));
    }
  };

  const bodyEl = {
    appendChild(el) {
      el.isConnected = true;
      el.remove = () => {
        el.isConnected = false;
        if (el.id && byId.get(el.id) === el) {
          byId.delete(el.id);
        }
      };
      appendedToBody.push(el);
      if (el.id) byId.set(el.id, el);
      indexBannerButtons(el);
      return el;
    }
  };

  const documentMock = {
    readyState: "complete",
    body: bodyEl,
    createElement: (tag) => makeMockElement(tag),
    getElementById: (id) => byId.get(id) || null,
    querySelector: (sel) => querySelectorImpl(sel),
    querySelectorAll: (sel) => querySelectorAllImpl(sel),
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    }
  };

  const windowMock = {
    location: {
      hostname: hostname ?? new URL(href).hostname,
      port: new URL(href).port,
      protocol: new URL(href).protocol,
      origin,
      href
    },
    chrome: null,
    addEventListener(type, fn) {
      if (!winListeners[type]) winListeners[type] = [];
      winListeners[type].push(fn);
    },
    getComputedStyle: () => ({ display: "block", visibility: "visible", pointerEvents: "auto", opacity: "1" })
  };
  windowMock.self = windowMock;
  windowMock.top = windowMock;

  const chromeMock = {
    storage: {
      local: {
        get(keys, cb) {
          if (typeof keys === "string") {
            cb({ [keys]: storageData[keys] });
          } else {
            cb({ ...storageData });
          }
        },
        set(obj, cb) {
          const changes = {};
          for (const [k, v] of Object.entries(obj || {})) {
            changes[k] = { oldValue: storageData[k], newValue: v };
            storageData[k] = v;
          }
          storageListeners.forEach(fn => fn(changes, "local"));
          if (cb) cb();
        }
      },
      onChanged: {
        addListener(fn) {
          storageListeners.push(fn);
        }
      }
    },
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
    MutationObserver: class MutationObserver { observe() {} disconnect() {} },
    requestAnimationFrame: () => 1,
    setTimeout: () => 1,
    clearTimeout: () => {},
    navigator: { clipboard: { writeText: async (value) => { clipboardWrites.push(value); } } },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };

  const code = fs.readFileSync(path.join(repoRoot, "extension/scripts/autofill.js"), "utf8");
  const wrapped = code.replace(/\}\)\(\);\s*$/, "  window.__testExports = { showSmartSaveBanner, checkAndShowPendingSave, toggleDropdown, showInlineToast, AU1_AF_I18N };\n})();");
  vm.runInNewContext(wrapped, sandbox, { filename: "extension/scripts/autofill.js" });

  return {
    exports: windowMock.__testExports,
    windowMock,
    byId,
    appendedToBody,
    sentMessages,
    clipboardWrites,
    chromeMock,
    storageData,
    getOnMessageListener: () => onMessageListener,
    triggerDocumentEvent: (type, evt) => {
      for (const fn of docListeners[type] || []) fn(evt);
    },
    triggerWindowEvent: (type, evt) => {
      for (const fn of winListeners[type] || []) fn(evt);
    },
    setQuerySelector(fn) { querySelectorImpl = fn; },
    setQuerySelectorAll(fn) { querySelectorAllImpl = fn; },
    setRuntimeLastError(err) { runtimeLastError = err; },
    setSendMessageResponder(fn) { sendMessageResponder = fn; }
  };
}

/**
 * In-memory mock ZK server implementing prelogin, register, login (with optional 2FA),
 * 2fa/verify, GET/PUT /api/vault/blob (with ETag & 409 conflict simulation), and sync endpoints.
 */
async function createMockZkServer({
  username = "alice",
  password = "MySecretMaster!2026",
  requires2fa = false,
  iterations = 100000,
  initialItems = [],
  folders = ["Personal", "Work", "Finance", "Social"],
  extraTopLevel = { created_at: 1700000000 },
  mode = "multi_user",
  userCount = 1,
  legacyUpgrade = false
} = {}) {
  const authSaltBytes = Au1Crypto.randomBytes(32);
  const authSaltB64 = Au1Crypto.bytesToBase64(authSaltBytes);
  const expectedAuthProof = await Au1Crypto.deriveAuthProofBase64(password, authSaltB64, iterations);

  const vaultSalt = Au1Crypto.randomBytes(32);
  const { key } = await Au1Crypto.deriveVaultKeyWithRaw(password, vaultSalt, iterations);
  const initVault = {
    version: 1,
    items: initialItems,
    folders,
    ...extraTopLevel,
    updated_at: 1700000100
  };
  let currentEnvelope = await Au1Crypto.encryptVaultEnvelope(initVault, key, {
    algorithm: "PBKDF2-HMAC-SHA256",
    salt_base64: Au1Crypto.bytesToBase64(vaultSalt),
    iterations
  });
  let currentEtag = "etag_v1";
  let etagCounter = 1;
  let currentToken = "zk_tok_1";
  let tokenCounter = 1;
  let unlockedTokenSet = new Set();
  const fetchCalls = [];
  let force409Once = false;
  let force401 = false;

  const handler = async (url, opts = {}) => {
    const method = (opts.method || "GET").toUpperCase();
    const headers = opts.headers || {};
    const bodyStr = typeof opts.body === "string" ? opts.body : "";
    fetchCalls.push({ url, method, headers: { ...headers }, body: bodyStr });

    if (force401 && !url.includes("/api/auth/") && !url.endsWith("/api/vault/status")) {
      return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
    }

    if (url.endsWith("/api/vault/status")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          exists: true,
          unlocked: false,
          mode,
          user_count: userCount,
          // Deliberately include a dummy session_token in single_user status to verify extension ignores it
          session_token: mode === "single_user" ? "ignored_status_token" : undefined
        })
      };
    }

    if (url.endsWith("/api/auth/zk/local-session")) {
      if (mode !== "single_user") {
        return { ok: false, status: 409, json: async () => ({ error: "Multi-user server" }) };
      }
      tokenCounter += 1;
      currentToken = `zk_local_tok_${tokenCounter}`;
      unlockedTokenSet.add(currentToken);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          success: true,
          token: currentToken,
          session_token: currentToken,
          mode: "single_user",
          zk_only: true
        })
      };
    }

    if (url.endsWith("/api/auth/zk/prelogin")) {
      const req = JSON.parse(bodyStr);
      if (legacyUpgrade) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ success: true, mode: "legacy_upgrade_required", kdf_iterations: 600000 })
        };
      }
      assert.equal(req.username, username);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          success: true,
          mode: "zk",
          auth_salt_base64: authSaltB64,
          kdf_iterations: iterations
        })
      };
    }

    if (url.endsWith("/api/auth/zk/register")) {
      const req = JSON.parse(bodyStr);
      currentEnvelope = req.envelope;
      etagCounter += 1;
      currentEtag = `etag_v${etagCounter}`;
      tokenCounter += 1;
      currentToken = `zk_tok_${tokenCounter}`;
      unlockedTokenSet.add(currentToken);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          success: true,
          token: currentToken,
          session_token: currentToken,
          username: req.username,
          etag: currentEtag,
          zk_only: true
        })
      };
    }

    if (url.endsWith("/api/auth/zk/login")) {
      const req = JSON.parse(bodyStr);
      if (req.username !== username || req.auth_proof_base64 !== expectedAuthProof) {
        return { ok: false, status: 401, json: async () => ({ error: "Invalid credentials" }) };
      }
      if (requires2fa) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            requires_2fa: true,
            temp_token: "tmp_2fa_999",
            username
          })
        };
      }
      tokenCounter += 1;
      currentToken = `zk_tok_${tokenCounter}`;
      unlockedTokenSet.add(currentToken);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          success: true,
          token: currentToken,
          session_token: currentToken,
          username,
          zk_only: true
        })
      };
    }

    if (url.endsWith("/api/auth/2fa/verify")) {
      const req = JSON.parse(bodyStr);
      if (req.temp_token !== "tmp_2fa_999" || req.totp_code !== "654321") {
        return { ok: false, status: 401, json: async () => ({ error: "Invalid 2FA code" }) };
      }
      tokenCounter += 1;
      currentToken = `zk_tok_${tokenCounter}`;
      unlockedTokenSet.add(currentToken);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          success: true,
          token: currentToken,
          session_token: currentToken,
          username,
          zk_only: true
        })
      };
    }

    if (url.endsWith("/api/vault/blob")) {
      if (mode !== "single_user") {
        const auth = headers["Authorization"] || "";
        const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
        if (!unlockedTokenSet.has(tok)) {
          return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
        }
      }
      if (method === "GET") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            envelope: currentEnvelope,
            etag: currentEtag,
            mode
          })
        };
      }
      if (method === "PUT") {
        const req = JSON.parse(bodyStr);
        if (force409Once || (req.expected_etag && req.expected_etag !== currentEtag)) {
          force409Once = false;
          return {
            ok: false,
            status: 409,
            json: async () => ({ error: "ETag conflict", server_etag: currentEtag })
          };
        }
        currentEnvelope = req.envelope;
        etagCounter += 1;
        currentEtag = `etag_v${etagCounter}`;
        return {
          ok: true,
          status: 200,
          json: async () => ({ success: true, etag: currentEtag })
        };
      }
    }

    if (url.endsWith("/api/vault/lock")) {
      const auth = headers["Authorization"] || "";
      const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      unlockedTokenSet.delete(tok);
      return { ok: true, status: 200, json: async () => ({ success: true, locked: true }) };
    }

    if (url.endsWith("/api/sync/status")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ active_provider: "gdrive", providers: { gdrive: { connected: true, name: "Google Drive" } } })
      };
    }

    if (url.endsWith("/api/sync/push")) {
      const auth = headers["Authorization"] || "";
      const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!unlockedTokenSet.has(tok)) {
        return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
      }
      return { ok: true, status: 200, json: async () => ({ success: true, timestamp: "now" }) };
    }

    if (url.endsWith("/api/sync/pull")) {
      const auth = headers["Authorization"] || "";
      const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!unlockedTokenSet.has(tok)) {
        return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
      }
      return { ok: true, status: 200, json: async () => ({ success: true, timestamp: "now" }) };
    }

    throw new Error(`Unexpected fetch: ${method} ${url}`);
  };

  return {
    handler,
    fetchCalls,
    getCurrentEnvelope: () => currentEnvelope,
    setCurrentEnvelope: (env, newEtag) => {
      currentEnvelope = env;
      if (newEtag) currentEtag = newEtag;
    },
    getCurrentEtag: () => currentEtag,
    setForce409Once: (v) => { force409Once = v; },
    setForce401: (v) => { force401 = v; }
  };
}

function assertNoMasterPasswordLeak(fetchCalls, masterPassword, contextLabel) {
  for (const call of fetchCalls) {
    assert.equal(call.url.includes(masterPassword), false, `${contextLabel}: master password leaked in URL ${call.url}`);
    assert.equal(JSON.stringify(call.headers).includes(masterPassword), false, `${contextLabel}: master password leaked in headers`);
    assert.equal(call.body.includes(masterPassword), false, `${contextLabel}: master password leaked in body of ${call.url}`);
  }
}

function assertEncryptedPayloadOnly(bodyStr, forbiddenStrings, contextLabel) {
  const parsed = JSON.parse(bodyStr);
  const env = parsed.envelope;
  assert.ok(env && typeof env === "object", `${contextLabel}: missing envelope`);
  assert.equal(env.format, "au1password-vault-v1");
  assert.equal(env.version, 1);
  assert.equal("items" in env, false, `${contextLabel}: plaintext items key found on envelope`);
  assert.equal("folders" in env, false, `${contextLabel}: plaintext folders key found on envelope`);
  assert.equal("password" in env, false, `${contextLabel}: plaintext password key found on envelope`);
  assert.equal("vault" in env, false, `${contextLabel}: plaintext vault key found on envelope`);
  for (const secret of forbiddenStrings) {
    assert.equal(bodyStr.includes(secret), false, `${contextLabel}: plaintext secret "${secret}" leaked in envelope payload`);
  }
}

async function main() {
  console.log("\n=== Extension Runtime QA Suite (Node VM) ===");

  await test("manifest.json: includes alarms permission, removes unused scripting & overly broad web_accessible_resources", async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(repoRoot, "extension/manifest.json"), "utf8"));
    assert.ok(manifest.permissions.includes("alarms"), "manifest.json must include 'alarms' permission");
    assert.equal(manifest.permissions.includes("scripting"), false, "manifest.json must not retain unused 'scripting' permission");
    assert.equal("web_accessible_resources" in manifest, false, "manifest.json must not expose unused web_accessible_resources");
  });

  await test("background: enforces TRUSTED_CONTEXTS on startup and purges session on onStartup", async () => {
    const bg = createBackgroundHarness({
      sessionStore: {
        vaultKeyB64: "stale_key",
        vaultSessionToken: "stale_tok",
        encryptedEnvelope: { stale: true }
      }
    });
    assert.equal(bg.accessLevels.length, 1);
    assert.equal(bg.accessLevels[0]?.accessLevel, "TRUSTED_CONTEXTS");

    await bg.triggerStartup();
    assert.equal(bg.sessionStore.vaultKeyB64, undefined);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
    assert.equal(bg.sessionStore.encryptedEnvelope, undefined);
    assert.ok(bg.badgeUpdates.some(b => b.text === "Locked"), "onStartup should set Locked badge");
  });

  await test("background: fetchWithTimeout completes real/mocked fetch without recursion", async () => {
    const bg = createBackgroundHarness();
    let seenSignal = null;
    bg.setFetch(async (_url, opts) => {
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

  await test("E2EE Negative Security: register, unlock, 2FA, saveItem, deleteItem, syncPush, syncPull, lock NEVER leak Master Password or plaintext items", async () => {
    const masterPw = "MySecretMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      requires2fa: true,
      iterations: 100000
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);

    // 1. Register new ZK user
    const reg = (await bg.sendMessage({
      action: "register",
      username: "newuser",
      password: masterPw,
      confirmPassword: masterPw
    })).resp;
    assert.equal(reg.success, true);
    assert.equal(reg.unlocked, true);
    const regCall = srv.fetchCalls.find(c => c.url.endsWith("/api/auth/zk/register"));
    assert.ok(regCall, "Expected /api/auth/zk/register call");
    assertEncryptedPayloadOnly(regCall.body, [masterPw], "zk/register");

    // Lock before testing 2FA login
    const lk1 = (await bg.sendMessage({ action: "lock" })).resp;
    assert.equal(lk1.success, true);
    assert.equal(bg.sessionStore.vaultKeyB64, undefined);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
    assert.equal(bg.sessionStore.encryptedEnvelope, undefined);

    // 2. Multi-user unlock -> requires_2fa (must not leak password)
    const ul2fa = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
    assert.equal(ul2fa.success, true);
    assert.equal(ul2fa.requires_2fa, true);
    assert.equal(ul2fa.temp_token, "tmp_2fa_999");
    assert.equal(bg.sessionStore.vaultKeyB64, undefined, "Session key must NOT be stored during awaiting_2fa");

    // 3. Complete 2FA and decrypt locally
    const v2fa = (await bg.sendMessage({
      action: "verify2faAndDecrypt",
      temp_token: "tmp_2fa_999",
      totp_code: "654321",
      password: masterPw,
      username: "alice"
    })).resp;
    assert.equal(v2fa.success, true);
    assert.equal(v2fa.unlocked, true);

    // Storage audit while unlocked
    assert.equal(bg.localStore.vaultKeyB64, undefined);
    assert.equal(bg.localStore.vaultSessionToken, undefined);
    assert.equal(bg.localStore.items, undefined);
    assert.equal(bg.sessionStore.items, undefined);
    assert.equal(bg.sessionStore.password, undefined);
    assert.ok(bg.sessionStore.vaultKeyB64, "Session storage holds vaultKeyB64 while unlocked");
    assert.ok(bg.sessionStore.encryptedEnvelope, "Session storage holds encryptedEnvelope while unlocked");
    assert.equal(bg.sessionStore.lockState, "unlocked");

    // 4. Save item (encrypted locally, zero plaintext in PUT /api/vault/blob)
    const itemSecretTitle = "KasikornSecretTitle";
    const itemSecretPass = "PlaintextItemSecret#99";
    const saveRes = (await bg.sendMessage({
      action: "saveItem",
      item: {
        title: itemSecretTitle,
        url: "https://kasikornbank.com/login",
        username: "alice_bank",
        password: itemSecretPass,
        custom_meta: { keepMe: 42 }
      }
    })).resp;
    assert.equal(saveRes.success, true);

    const putCall = [...srv.fetchCalls].reverse().find(c => c.url.endsWith("/api/vault/blob") && c.method === "PUT");
    assert.ok(putCall);
    assertEncryptedPayloadOnly(putCall.body, [masterPw, itemSecretTitle, itemSecretPass, "alice_bank"], "PUT /api/vault/blob save");

    // 5. Sync status, push, pull attach Bearer auth
    const syncSt = (await bg.sendMessage({ action: "getSyncStatus" })).resp;
    assert.equal(syncSt.success, true);
    const syncStatusCall = srv.fetchCalls.find(c => c.url.endsWith("/api/sync/status"));
    assert.match(syncStatusCall.headers["Authorization"] || "", /^Bearer zk_tok_/);

    const pushRes = (await bg.sendMessage({ action: "syncPush" })).resp;
    assert.equal(pushRes.success, true);
    const pullRes = (await bg.sendMessage({ action: "syncPull" })).resp;
    assert.equal(pullRes.success, true);

    // 6. Soft delete & permanent delete
    const itemsList = (await bg.sendMessage({ action: "getItems" })).resp;
    assert.equal(itemsList.items.length, 1);
    assert.deepEqual(itemsList.items[0].custom_meta, { keepMe: 42 });
    const createdId = itemsList.items[0].id;

    const softDel = (await bg.sendMessage({ action: "deleteItem", id: createdId, permanent: false })).resp;
    assert.equal(softDel.success, true);
    const afterSoft = (await bg.sendMessage({ action: "getItems" })).resp;
    assert.equal(afterSoft.items[0].trashed, true);
    assert.deepEqual(afterSoft.items[0].custom_meta, { keepMe: 42 });

    const permDel = (await bg.sendMessage({ action: "deleteItem", id: createdId, permanent: true })).resp;
    assert.equal(permDel.success, true);
    const afterPerm = (await bg.sendMessage({ action: "getItems" })).resp;
    assert.equal(afterPerm.items.length, 0);

    // 7. Lock clears all session secrets
    const lk2 = (await bg.sendMessage({ action: "lock" })).resp;
    assert.equal(lk2.success, true);
    assert.equal(bg.sessionStore.vaultKeyB64, undefined);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
    assert.equal(bg.sessionStore.encryptedEnvelope, undefined);
    assert.equal(bg.localStore.vaultKeyB64, undefined);

    // Final negative leak check across ALL fetch calls
    assertNoMasterPasswordLeak(srv.fetchCalls, masterPw, "Full ZK lifecycle");
    const legacyCalls = srv.fetchCalls.filter(c =>
      c.url.includes("/api/vault/unlock") || c.url.includes("/api/vault/items") || c.url.includes("/api/vault/save")
    );
    assert.equal(legacyCalls.length, 0, "Extension must never call legacy plaintext endpoints");
  });

  await test("background: lock clears local secrets before a slow server request and preserves a later unlock", async () => {
    const masterPw = "LockRaceMaster!2026";
    const srv = await createMockZkServer({ username: "alice", password: masterPw, iterations: 100000 });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);
    const lockedToken = bg.sessionStore.vaultSessionToken;

    let releaseLockRequest;
    let notifyLockRequest;
    const lockRequestStarted = new Promise(resolve => { notifyLockRequest = resolve; });
    let lockRequestAtStart;
    bg.setFetch((url, options) => {
      if (url.endsWith("/api/vault/lock")) {
        lockRequestAtStart = {
          method: options.method,
          headers: options.headers,
          hasVaultKey: Boolean(bg.sessionStore.vaultKeyB64),
          hasSessionToken: Boolean(bg.sessionStore.vaultSessionToken),
          body: options.body
        };
        notifyLockRequest();
        return new Promise(resolve => {
          releaseLockRequest = () => resolve({ ok: true, status: 200, json: async () => ({ success: true }) });
        });
      }
      return srv.handler(url, options);
    });

    const lockPromise = bg.sendMessage({ action: "lock" });
    try {
      await lockRequestStarted;
      assert.equal(lockRequestAtStart.hasVaultKey, false, "local key must be gone before the lock request starts");
      assert.equal(lockRequestAtStart.hasSessionToken, false, "local token must be gone before the lock request starts");
      assert.equal(lockRequestAtStart.method, "POST");
      assert.equal(lockRequestAtStart.headers.Authorization, `Bearer ${lockedToken}`, "the request must use its captured token");
      assert.equal(lockRequestAtStart.headers["X-Vault-Token"], lockedToken);
      assert.equal(lockRequestAtStart.body, undefined, "the server lock request must not include a password or vault data");

      const whileLocked = (await bg.sendMessage({ action: "getItems" })).resp;
      assert.equal(whileLocked.success, false, "local reads must observe the locked state while the server is slow");

      const laterUnlock = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
      assert.equal(laterUnlock.success, true);
      const laterKey = bg.sessionStore.vaultKeyB64;
      assert.ok(laterKey, "the later unlock should install a local vault key");

      releaseLockRequest();
      assert.equal((await lockPromise).resp.success, true);
      assert.equal(bg.sessionStore.vaultKeyB64, laterKey, "a slow lock response must not clear a later unlock");
      assert.equal(bg.sessionStore.lockState, "unlocked");
    } finally {
      releaseLockRequest?.();
      await lockPromise;
    }
  });

  await test("background: popup-only actions reject content-script and external senders while content-script save remains valid", async () => {
    const masterPw = "SenderGuardMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [{
        id: "bank-login",
        title: "Bank",
        url: "https://bank.com/login",
        urls: ["https://login.bank.com"],
        username: "alice",
        password: "bank-secret"
      }]
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);

    let tabQueries = 0;
    let tabMessages = 0;
    bg.setTabsQuery((_query, cb) => {
      tabQueries += 1;
      cb([{ id: 71, url: "https://evil.bank.com/login" }]);
    });
    bg.setTabsSendMessage((_id, _message, cb) => {
      tabMessages += 1;
      cb({ filled: true });
    });

    const contentSender = {
      id: bg.chromeMock.runtime.id,
      url: "https://bank.com/login",
      tab: { id: 71, url: "https://bank.com/login" }
    };
    const popupOnlyRequests = [
      { action: "getItems" },
      { action: "deleteItem", id: "bank-login" },
      { action: "setServerUrl", serverUrl: "https://attacker.example" },
      { action: "setAutoLockMins", autoLockMins: 5 },
      { action: "getSyncStatus" },
      { action: "syncPush" },
      { action: "syncPull" },
      { action: "autofill", itemId: "bank-login" },
      { action: "register", username: "attacker", password: "OtherMaster!2026" },
      { action: "unlock", username: "alice", password: masterPw },
      { action: "verify2faAndDecrypt", temp_token: "tmp_2fa_999", totp_code: "123456", username: "alice", password: masterPw },
      { action: "lock" }
    ];
    const callsBeforeRejectedMessages = srv.fetchCalls.length;
    const untrustedSenders = [
      contentSender,
      { id: "attacker-extension-id", url: "chrome-extension://attacker-extension-id/popup/popup.html" }
    ];
    for (const sender of untrustedSenders) {
      for (const request of popupOnlyRequests) {
        const response = (await bg.sendMessage(request, sender)).resp;
        assert.equal(response.success, false, `${request.action} must reject an untrusted sender`);
        assert.match(response.error, /extension/i, `${request.action} should explain the sender restriction`);
      }
    }
    assert.equal(srv.fetchCalls.length, callsBeforeRejectedMessages, "rejected messages must not reach server APIs");
    assert.equal(bg.sessionStore.lockState, "unlocked", "untrusted lock messages must not clear the active session");
    assert.equal(bg.localStore.serverUrl, undefined);
    assert.equal(bg.localStore.autoLockMins, undefined);
    assert.equal(tabQueries, 0, "rejected autofill must not inspect or target the active tab");
    assert.equal(tabMessages, 0);

    const spoofedExtensionUrl = (await bg.sendMessage(
      { action: "getItems" },
      { id: "attacker-extension", url: `chrome-extension://${bg.chromeMock.runtime.id}/popup/popup.html` }
    )).resp;
    assert.equal(spoofedExtensionUrl.success, false, "an extension URL without this extension's sender id must be rejected");

    const saved = (await bg.sendMessage({
      action: "saveItem",
      item: { id: "content-save", title: "Saved from page", url: "https://bank.com/login", username: "bob", password: "save-secret" }
    }, contentSender)).resp;
    assert.equal(saved.success, true, "content scripts must retain the saveItem flow");

    const blockedSubdomainFill = (await bg.sendMessage({ action: "autofill", itemId: "bank-login" })).resp;
    assert.equal(blockedSubdomainFill.success, false, "an unapproved subdomain must not receive credentials");
    assert.match(blockedSubdomainFill.error, /approved|domain/i);
    assert.equal(tabMessages, 0);

    bg.setTabsQuery((_query, cb) => cb([{ id: 72, url: "https://login.bank.com/signin" }]));
    const approvedSubdomainFill = (await bg.sendMessage({ action: "autofill", itemId: "bank-login" })).resp;
    assert.equal(approvedSubdomainFill.success, true, "an explicitly listed subdomain may receive credentials");
    assert.equal(tabMessages, 1);
  });

  await test("E2EE Autofill & Origin Security: zero network requests during getLoginsForHost and inspectLoginSubmit", async () => {
    const masterPw = "AutofillMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      requires2fa: false,
      iterations: 100000,
      initialItems: [
        {
          id: "b1",
          title: "Bank",
          url: "https://bank.com/login",
          urls: ["https://login.bank.com"],
          username: "alice",
          password: "oldPassword!"
        },
        {
          id: "child-bank",
          title: "Child Bank",
          url: "https://child.bank.com/login",
          username: "child",
          password: "child-secret"
        }
      ]
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);

    const ul = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
    assert.equal(ul.success, true);

    const countBeforeAutofill = srv.fetchCalls.length;

    // Cross-origin spoofing in getLoginsForHost
    const spoofedGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { tab: { url: "https://evil.com/phish" } }
    )).resp;
    assert.equal(spoofedGet.success, false);
    assert.match(spoofedGet.error, /Security violation/i);

    // Web iframe inside extension tab rejected
    const extIframeSpoof = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { url: "https://evil.com/embed", tab: { url: "chrome-extension://test-ext/popup.html" } }
    )).resp;
    assert.equal(extIframeSpoof.success, false);
    assert.match(extIframeSpoof.error, /Frame origin mismatch/i);

    // Cross-origin web iframe inside web tab rejected
    const webIframeSpoof = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { url: "https://evil.com/iframe", tab: { url: "https://bank.com/login" } }
    )).resp;
    assert.equal(webIframeSpoof.success, false);
    assert.match(webIframeSpoof.error, /Frame origin mismatch/i);

    // Missing tab URL rejected
    const missingTabGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      {}
    )).resp;
    assert.equal(missingTabGet.success, false);
    assert.match(missingTabGet.error, /Missing sender tab URL/i);

    // Valid getLoginsForHost
    const validGet = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { id: bg.chromeMock.runtime.id, url: "https://bank.com/signin", tab: { url: "https://bank.com/signin" } }
    )).resp;
    assert.equal(validGet.success, true);
    assert.equal(validGet.matched.length, 1);

    const unapprovedSubdomain = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "evil.bank.com" },
      { id: bg.chromeMock.runtime.id, url: "https://evil.bank.com/signin", tab: { url: "https://evil.bank.com/signin" } }
    )).resp;
    assert.equal(unapprovedSubdomain.success, true);
    assert.equal(unapprovedSubdomain.matched.length, 0, "the parent-domain item must not match an unapproved subdomain");

    const explicitlyApprovedSubdomain = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "login.bank.com" },
      { id: bg.chromeMock.runtime.id, url: "https://login.bank.com/signin", tab: { url: "https://login.bank.com/signin" } }
    )).resp;
    assert.equal(explicitlyApprovedSubdomain.success, true);
    assert.equal(explicitlyApprovedSubdomain.matched.length, 1, "an explicitly scoped subdomain should match");

    const spoofedParentHost = (await bg.sendMessage(
      { action: "getLoginsForHost", host: "bank.com" },
      { id: bg.chromeMock.runtime.id, url: "https://evil.bank.com/signin", tab: { url: "https://evil.bank.com/signin" } }
    )).resp;
    assert.equal(spoofedParentHost.success, false, "the requested host must match the actual tab host exactly");
    assert.match(spoofedParentHost.error, /Host mismatch/i);

    // Valid inspectLoginSubmit update & new
    const updateSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { username: "alice", password: "newPassword!" } },
      { tab: { url: "https://login.bank.com/auth" } }
    )).resp;
    assert.equal(updateSubmit.success, true);
    assert.equal(updateSubmit.suggestion.actionType, "update");
    assert.equal(updateSubmit.suggestion.host, "login.bank.com");

    const newSiteSubmit = (await bg.sendMessage(
      { action: "inspectLoginSubmit", creds: { host: "freshsite.org", username: "bob", password: "pw1" } },
      { tab: { url: "https://freshsite.org/signup" } }
    )).resp;
    assert.equal(newSiteSubmit.success, true);
    assert.equal(newSiteSubmit.suggestion.actionType, "new");
    assert.equal(newSiteSubmit.suggestion.host, "freshsite.org");

    assert.equal(srv.fetchCalls.length - countBeforeAutofill, 0, "Autofill and submit inspection must make ZERO network requests");
  });

  await test("MV3 SW Suspension Resilience & Auto-Lock Alarm: re-hydrates from chrome.storage.session and locks on alarm", async () => {
    const masterPw = "SuspendMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [{ id: "keep_1", title: "SavedSite", url: "https://saved.dev", username: "u", password: "p" }],
      extraTopLevel: { created_at: 1711111111, customRootTag: "preserve-me" }
    });

    const sharedLocal = {};
    const sharedSession = {};
    const bg1 = createBackgroundHarness({ localStore: sharedLocal, sessionStore: sharedSession });
    bg1.setFetch(srv.handler);

    const ul = (await bg1.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
    assert.equal(ul.success, true);
    assert.ok(bg1.alarmsCreated.some(a => a.name === "au1_auto_lock"), "Unlock must schedule au1_auto_lock alarm");

    // Simulate MV3 SW termination: spin up a brand new VM with fresh RAM, sharing only chrome.storage.local/session
    const bg2 = createBackgroundHarness({ localStore: sharedLocal, sessionStore: sharedSession });
    bg2.setFetch(srv.handler);

    const callsBeforeWake = srv.fetchCalls.length;
    const itemsRes = (await bg2.sendMessage({ action: "getItems" })).resp;
    assert.equal(itemsRes.success, true);
    assert.equal(itemsRes.items.length, 1);
    assert.equal(itemsRes.items[0].title, "SavedSite");
    assert.equal(srv.fetchCalls.length, callsBeforeWake, "Re-hydration + getItems requires zero network calls");

    // Save item after SW restart (IV rotates, salt preserved, unknown top-level keys preserved)
    const oldIv = srv.getCurrentEnvelope().cipher.iv_base64;
    const oldSalt = srv.getCurrentEnvelope().kdf.salt_base64;
    const saveAfterWake = (await bg2.sendMessage({
      action: "saveItem",
      item: { title: "AfterWake", url: "https://wake.dev", username: "w", password: "pw2" }
    })).resp;
    assert.equal(saveAfterWake.success, true);
    assert.notEqual(srv.getCurrentEnvelope().cipher.iv_base64, oldIv, "AES-GCM IV must rotate on every save");
    assert.equal(srv.getCurrentEnvelope().kdf.salt_base64, oldSalt, "KDF salt must be preserved on save");

    // Trigger auto-lock alarm
    await bg2.triggerAlarm("au1_auto_lock");
    assert.equal(sharedSession.vaultKeyB64, undefined);
    assert.equal(sharedSession.vaultSessionToken, undefined);
    assert.equal(sharedSession.encryptedEnvelope, undefined);
    assert.equal(sharedSession.lastLockReason, "auto_locked");

    const statusAfterAlarm = (await bg2.sendMessage({ action: "getStatus" })).resp;
    assert.equal(statusAfterAlarm.success, true);
    assert.equal(statusAfterAlarm.data.unlocked, false);
    assert.equal(statusAfterAlarm.data.lastLockReason, "auto_locked");

    const lockedGet = (await bg2.sendMessage({ action: "getItems" })).resp;
    assert.equal(lockedGet.success, false);
  });

  await test("background: 409 Conflict deterministic LWW merge + folders/unknown fields preservation", async () => {
    const masterPw = "ConflictMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [
        { id: "shared_1", title: "Shared Old", url: "https://shared.com", username: "u1", password: "p1", updated_at: 100, customField: "orig" }
      ],
      folders: ["Personal", "Work"],
      extraTopLevel: { created_at: 1700000000, preservedRoot: "yes" }
    });

    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);

    // Another client updates remote vault concurrently (new item + newer edit on shared_1 + new folder)
    const remoteSalt = Au1Crypto.base64ToBytes(srv.getCurrentEnvelope().kdf.salt_base64);
    const { key: sameKey } = await Au1Crypto.deriveVaultKeyWithRaw(masterPw, remoteSalt, 100000);
    const remoteVault = {
      version: 1,
      items: [
        { id: "shared_1", title: "Shared Remote Newer", url: "https://shared.com", username: "u1", password: "p_remote", updated_at: 9999999999, customField: "remote" },
        { id: "remote_only", title: "Remote Item", url: "https://remote.dev", username: "r", password: "rp", updated_at: 500 }
      ],
      folders: ["Personal", "Finance"],
      created_at: 1700000000,
      preservedRoot: "yes",
      updated_at: 500
    };
    const remoteEnv = await Au1Crypto.encryptVaultEnvelope(remoteVault, sameKey, srv.getCurrentEnvelope().kdf);
    srv.setCurrentEnvelope(remoteEnv, "etag_remote_2");

    // Local extension saves a new item without knowing about remote_2 -> triggers 409 -> fetches & merges -> retries PUT
    const saveRes = (await bg.sendMessage({
      action: "saveItem",
      item: { id: "local_new", title: "Local New", url: "https://local.dev", username: "l", password: "lp" }
    })).resp;
    assert.equal(saveRes.success, true);

    const decAfterMerge = await Au1Crypto.decryptVaultEnvelope(srv.getCurrentEnvelope(), masterPw);
    assert.equal(decAfterMerge.vault.preservedRoot, "yes");
    assert.deepEqual(decAfterMerge.vault.folders, ["Personal", "Finance", "Work"]);
    const ids = decAfterMerge.vault.items.map(i => i.id).sort();
    assert.deepEqual(ids, ["local_new", "remote_only", "shared_1"]);
    const sharedAfter = decAfterMerge.vault.items.find(i => i.id === "shared_1");
    assert.equal(sharedAfter.title, "Shared Remote Newer");
  });

  await test("background: legacy_upgrade_required refuses fallback to /api/vault/unlock; single-user loopback vs non-loopback enforcement", async () => {
    const legacySrv = await createMockZkServer({
      username: "olduser",
      password: "OldPassword!2026",
      legacyUpgrade: true
    });
    const bg1 = createBackgroundHarness();
    bg1.setFetch(legacySrv.handler);

    const res = (await bg1.sendMessage({ action: "unlock", username: "olduser", password: "OldPassword!2026" })).resp;
    assert.equal(res.success, false);
    assert.equal(res.legacy_upgrade_required, true);
    assert.match(res.error, /Web Vault/i);
    assertNoMasterPasswordLeak(legacySrv.fetchCalls, "OldPassword!2026", "legacy_upgrade_required");
    assert.equal(legacySrv.fetchCalls.some(c => c.url.includes("/api/vault/unlock")), false);

    // Single-user loopback works on http://127.0.0.1:8765 without username
    const localPw = "LocalLoopback!2026";
    const singleSrv = await createMockZkServer({
      password: localPw,
      iterations: 100000,
      mode: "single_user",
      userCount: 0,
      initialItems: [{ id: "loc_1", title: "Desktop Item", url: "https://desk.local", username: "d", password: "dp" }]
    });
    const bg2 = createBackgroundHarness({ localStore: { serverUrl: "http://127.0.0.1:8765" } });
    bg2.setFetch(singleSrv.handler);

    const localUnlock = (await bg2.sendMessage({ action: "unlock", username: "", password: localPw })).resp;
    assert.equal(localUnlock.success, true);
    assert.equal(localUnlock.unlocked, true);
    const localItems = (await bg2.sendMessage({ action: "getItems" })).resp;
    assert.equal(localItems.items[0].title, "Desktop Item");
    assertNoMasterPasswordLeak(singleSrv.fetchCalls, localPw, "single-user loopback");

    // Non-loopback host rejects passwordless/username-less single-user mode
    const bg3 = createBackgroundHarness({ localStore: { serverUrl: "https://remote.example.com" } });
    bg3.setFetch(singleSrv.handler);
    const remoteNoUser = (await bg3.sendMessage({ action: "unlock", username: "", password: localPw })).resp;
    assert.equal(remoteNoUser.success, false);
    assert.match(remoteNoUser.error, /Username is required/i);
  });

  await test("background: single-flight unlock guard rejects concurrent unlock & autoLockMins validates allowed values", async () => {
    const bg = createBackgroundHarness();
    let releasePrelogin;
    bg.setFetch(async (url) => {
      if (url.endsWith("/api/auth/zk/prelogin")) {
        await new Promise(r => { releasePrelogin = r; });
        return { ok: false, status: 401, json: async () => ({ error: "Stop" }) };
      }
      throw new Error(`Unexpected ${url}`);
    });

    const p1 = bg.sendMessage({ action: "unlock", username: "alice", password: "pw1" });
    await new Promise(r => setTimeout(r, 10));
    const p2 = await bg.sendMessage({ action: "unlock", username: "alice", password: "pw2" });
    assert.equal(p2.resp.success, false);
    assert.match(p2.resp.error, /already in progress/i);
    releasePrelogin();
    await p1;

    // autoLockMins
    const defMins = (await bg.sendMessage({ action: "getAutoLockMins" })).resp;
    assert.equal(defMins.success, true);
    assert.equal(defMins.autoLockMins, 15);

    const badMins = (await bg.sendMessage({ action: "setAutoLockMins", autoLockMins: 99 })).resp;
    assert.equal(badMins.success, false);

    const okMins = (await bg.sendMessage({ action: "setAutoLockMins", autoLockMins: 30 })).resp;
    assert.equal(okMins.success, true);
    assert.equal(okMins.autoLockMins, 30);
    assert.equal(bg.localStore.autoLockMins, 30);

    // autoLockMins = 0 clears alarm and keeps session unlocked across getItems
    const zeroMins = (await bg.sendMessage({ action: "setAutoLockMins", autoLockMins: 0 })).resp;
    assert.equal(zeroMins.success, true);
    assert.equal(bg.localStore.autoLockMins, 0);
  });

  await test("background: 401 session expiry and syncPull/409 key rotation lock cleanly", async () => {
    const masterPw = "RotateMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [{ id: "k1", title: "Initial", url: "https://init.dev", username: "a", password: "p" }]
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);

    // 1. Key rotation on syncPull (new salt) locks cleanly with key_rotated
    const rotated = await Au1Crypto.createEmptyEncryptedVault("BrandNewMaster!2026", 100000);
    srv.setCurrentEnvelope(rotated.envelope, "etag_rotated");
    const pullRes = (await bg.sendMessage({ action: "syncPull" })).resp;
    assert.equal(pullRes.success, false);
    assert.match(pullRes.error, /key changed/i);
    assert.equal(bg.sessionStore.vaultKeyB64, undefined);
    assert.equal(bg.sessionStore.lastLockReason, "key_rotated");

    // 2. Re-unlock with new password, then test 401 expiry on saveItem clears session secrets
    const srv2 = await createMockZkServer({ username: "alice", password: masterPw, iterations: 100000 });
    bg.setFetch(srv2.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);
    assert.ok(bg.sessionStore.vaultKeyB64);

    srv2.setForce401(true);
    const save401 = (await bg.sendMessage({
      action: "saveItem",
      item: { title: "X", url: "https://x.dev", username: "u", password: "p" }
    })).resp;
    assert.equal(save401.success, false);
    assert.match(save401.error, /expired/i);
    assert.equal(bg.sessionStore.vaultKeyB64, undefined);
    assert.equal(bg.sessionStore.vaultSessionToken, undefined);
  });

  await test("background: autofill responds asynchronously and propagates errors & content script result", async () => {
    const masterPw = "AutofillItemMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [{
        id: "autofill-item",
        title: "Example",
        url: "https://example.com/login",
        username: "alice",
        password: "example-secret"
      }]
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);
    assert.equal((await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp.success, true);

    bg.setTabsQuery((_q, cb) => setTimeout(() => cb([{ id: 42, url: "https://example.com/login" }]), 10));
    bg.setTabsSendMessage((tabId, msg, cb) => {
      assert.equal(tabId, 42);
      assert.equal(msg.action, "fillCredentials");
      assert.equal(msg.host, "example.com");
      assert.equal(msg.username, "alice");
      assert.equal(msg.password, "example-secret");
      setTimeout(() => cb({ filled: true }), 10);
    });
    const okRes = await bg.sendMessage({ action: "autofill", itemId: "autofill-item" });
    assert.equal(okRes.resp.success, true);
    assert.equal(okRes.resp.data.filled, true);

    bg.setTabsSendMessage((_tabId, _msg, cb) => {
      bg.chromeMock.runtime.lastError = { message: "Could not establish connection. Receiving end does not exist." };
      cb(undefined);
      bg.chromeMock.runtime.lastError = null;
    });
    const errRes = await bg.sendMessage({ action: "autofill", itemId: "autofill-item" });
    assert.equal(errRes.resp.success, false);
    assert.match(errRes.resp.error, /Receiving end does not exist/);

    bg.setTabsQuery((_q, cb) => cb([]));
    const noTabRes = await bg.sendMessage({ action: "autofill", itemId: "autofill-item" });
    assert.equal(noTabRes.resp.success, false);
    assert.match(noTabRes.resp.error, /No active tab/i);
  });

  await test("popup: E2EE 2FA flow sends verify2faAndDecrypt and clears password; Create Account calls register; auto-lock & legacy banner work", async () => {
    const sent = [];
    const pop = createPopupHarness();
    pop.setSendMessageResponder((msg, cb) => {
      sent.push(msg);
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl: "https://au1password.onrender.com" });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "setAutoLockMins") return cb({ success: true, autoLockMins: msg.autoLockMins });
      if (msg.action === "getStatus") {
        return cb({
          success: true,
          data: { unlocked: false, lastLockReason: "auto_locked", mode: "multi_user", user_count: 1 },
          serverUrl: "https://au1password.onrender.com"
        });
      }
      if (msg.action === "unlock") {
        if (msg.username === "legacyuser") {
          return cb({
            success: false,
            legacy_upgrade_required: true,
            mode: "legacy_upgrade_required",
            error: "Upgrade on Web Vault",
            serverUrl: "https://au1password.onrender.com"
          });
        }
        return cb({ success: true, requires_2fa: true, temp_token: "tmp_pop_1", username: msg.username });
      }
      if (msg.action === "verify2faAndDecrypt") {
        return cb({ success: true, unlocked: true, data: { unlocked: true, username: msg.username } });
      }
      if (msg.action === "register") {
        return cb({ success: true, unlocked: true, data: { unlocked: true, username: msg.username } });
      }
      if (msg.action === "getItems") return cb({ success: true, items: [] });
      if (msg.action === "getSyncStatus") return cb({ success: true, data: {} });
      return cb({ success: false });
    });

    // Trigger loadVaultData to inspect auto_locked banner
    pop.sandbox.loadVaultData();
    const bannerEl = pop.getEl("popupLockReasonBanner");
    assert.equal(bannerEl.style.display, "block");
    assert.match(bannerEl.textContent, /auto-locked due to inactivity/i);

    // 1. Legacy upgrade required prompt shows Web Vault link and clears password
    pop.getEl("popupUsername").value = "legacyuser";
    pop.getEl("popupMasterPass").value = "LegacyPw!1";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.equal(pop.getEl("legacyUpgradeBox").style.display, "block");
    assert.equal(pop.getEl("linkLegacyUpgrade").href, "https://au1password.onrender.com/?action=migrate-legacy");
    assert.equal(pop.getEl("popupMasterPass").value, "");

    // 2. Two-step 2FA unlock keeps password only until verify2faAndDecrypt completes, then clears it
    pop.getEl("popupUsername").value = "alice";
    pop.getEl("popupMasterPass").value = "SecretMaster!2026";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.equal(pop.getEl("popup2faWrapper").style.display, "block");
    assert.equal(pop.getEl("popupMasterPass").value, "SecretMaster!2026");

    // Cancel 2FA clears password and hides 2FA wrapper
    pop.getEl("btnCancel2fa").click();
    assert.equal(pop.getEl("popup2faWrapper").style.display, "none");
    assert.equal(pop.getEl("popupMasterPass").value, "");

    // Re-initiate 2FA and complete verify2faAndDecrypt
    pop.getEl("popupUsername").value = "alice";
    pop.getEl("popupMasterPass").value = "SecretMaster!2026";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    pop.getEl("popup2faCode").value = "123456";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    const verifyMsg = sent.find(m => m.action === "verify2faAndDecrypt");
    assert.ok(verifyMsg, "Expected verify2faAndDecrypt message");
    assert.equal(verifyMsg.temp_token, "tmp_pop_1");
    assert.equal(verifyMsg.totp_code, "123456");
    assert.equal(verifyMsg.password, "SecretMaster!2026");
    assert.equal(pop.getEl("popupMasterPass").value, "", "Password must be cleared after verify2faAndDecrypt");

    // 3. Create Account toggle & register action
    pop.sandbox.handleLockVault();
    pop.getEl("btnToggleAuthMode").click();
    assert.equal(pop.getEl("confirmPassWrapper").style.display, "block");
    pop.getEl("popupUsername").value = "newbob";
    pop.getEl("popupMasterPass").value = "NewMaster!2026";
    pop.getEl("popupConfirmPass").value = "NewMaster!2026";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    const regMsg = sent.find(m => m.action === "register");
    assert.ok(regMsg, "Expected register message");
    assert.equal(regMsg.username, "newbob");
    assert.equal(regMsg.password, "NewMaster!2026");
    assert.equal(pop.getEl("popupMasterPass").value, "");
    assert.equal(pop.getEl("popupConfirmPass").value, "");

    // 4. Settings Auto-Lock select updates background setting
    const autoLockSel = pop.getEl("settingAutoLockMins");
    autoLockSel.value = "30";
    autoLockSel.dispatchEvent({ type: "change" });
    const setAutoMsg = sent.find(m => m.action === "setAutoLockMins");
    assert.ok(setAutoMsg, "Expected setAutoLockMins message");
    assert.equal(setAutoMsg.autoLockMins, 30);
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
    pop.sandbox.autofillCredentials("item-1");
    assert.equal(toastEl.textContent, "Receiving end does not exist");
    assert.equal(toastEl.classList.contains("toast-error"), true);

    pop.setRuntimeLastError(null);
    pop.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "No login fields found on page" }));
    pop.sandbox.autofillCredentials("item-1");
    assert.equal(toastEl.textContent, "No login fields found on page");
    assert.equal(toastEl.classList.contains("toast-error"), true);

    pop.setSendMessageResponder((_msg, cb) => cb({ success: true }));
    pop.sandbox.autofillCredentials("item-1");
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
    assert.match(popupHtml, /id="linkLegacyUpgrade"[^>]*rel="noopener noreferrer"|rel="noopener noreferrer"[^>]*id="linkLegacyUpgrade"/);
  });

  await test("popup: switching from a local single-user vault to cloud restores username entry", async () => {
    const pop = createPopupHarness();
    let serverUrl = "https://au1password.onrender.com";
    let mode = { mode: "multi_user", user_count: 1 };
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: false, ...mode } });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl });
      if (msg.action === "getSyncStatus") return cb({ success: true, data: {} });
      if (msg.action === "setServerUrl") {
        serverUrl = msg.serverUrl;
        mode = serverUrl === "http://127.0.0.1:8765"
          ? { mode: "single_user", user_count: 0 }
          : { mode: "multi_user", user_count: 1 };
        return cb({ success: true, serverUrl });
      }
      return cb({ success: false });
    });

    pop.getEl("btnPresetLocal").click();
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "none");

    pop.getEl("btnPresetCloud").click();
    assert.equal(pop.getEl("rememberedAccountBox").style.display, "none");
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "block");
    assert.equal(pop.getEl("unlockSubtitle").textContent, "Enter your username and master password.");
  });

  await test("popup: every locked transition clears cached item secrets", async () => {
    const pop = createPopupHarness();
    vm.runInContext("allItems = [{ id: 'cached', password: 'popup-secret' }]", pop.sandbox);
    pop.getEl("allItemsList").appendChild(makeMockElement("div", "cached-item"));
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      if (msg.action === "getItems") return cb({ success: false, error: "Vault session expired" });
      return cb({ success: false });
    });

    pop.sandbox.loadVaultData();
    assert.equal(vm.runInContext("allItems.length", pop.sandbox), 0);
    assert.equal(pop.getEl("allItemsList").children.length, 0);
    assert.equal(pop.bodyEl.classList.contains("vault-locked"), true);
  });

  await test("popup: server switching invalidates pending item responses before new status returns", async () => {
    const pop = createPopupHarness();
    let statusRequests = 0;
    let finishOldItems;
    let finishNewStatus;
    let switchedServerUrl = "http://127.0.0.1:8765";
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getStatus") {
        statusRequests += 1;
        if (statusRequests === 1) {
          return cb({ success: true, data: { unlocked: true, mode: "single_user", user_count: 0 } });
        }
        finishNewStatus = cb;
        return;
      }
      if (msg.action === "getItems") {
        finishOldItems = cb;
        return;
      }
      if (msg.action === "setServerUrl") {
        switchedServerUrl = msg.serverUrl;
        return cb({ success: true, serverUrl: switchedServerUrl });
      }
      return cb({ success: false });
    });

    pop.sandbox.loadVaultData();
    assert.equal(typeof finishOldItems, "function", "the local unlocked vault should start a getItems request");

    pop.getEl("btnPresetCloud").click();
    assert.equal(switchedServerUrl, "https://au1password.onrender.com");
    assert.equal(typeof finishNewStatus, "function", "the new server status should remain pending");

    finishOldItems({
      success: true,
      items: [{ id: "old-vault-item", title: "Old local item", username: "alice", password: "old-secret" }]
    });

    assert.equal(vm.runInContext("allItems.length", pop.sandbox), 0, "old server items must not repopulate the popup");
    assert.equal(pop.getEl("allItemsList").children.length, 0, "old server credentials must not be rendered");
    assert.equal(pop.bodyEl.classList.contains("vault-locked"), true, "the popup must stay locked while new status is pending");

    finishNewStatus({ success: true, data: { unlocked: false, mode: "multi_user", user_count: 1 } });
    assert.equal(vm.runInContext("allItems.length", pop.sandbox), 0);
    assert.equal(pop.bodyEl.classList.contains("vault-locked"), true);
  });

  await test("popup: delayed getItems success cannot repopulate items after the vault locks", async () => {
    const pop = createPopupHarness();
    let finishGetItems;
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getStatus") {
        return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      }
      if (msg.action === "getItems") {
        finishGetItems = cb;
        return;
      }
      return cb({ success: false });
    });

    pop.sandbox.loadVaultData();
    assert.equal(typeof finishGetItems, "function", "unlocked status should start an item read");

    pop.sandbox.setExtensionLockedState(true);
    finishGetItems({
      success: true,
      items: [{ id: "stale-secret", title: "Stale item", username: "alice", password: "must-not-return" }]
    });

    assert.equal(vm.runInContext("allItems.length", pop.sandbox), 0, "stale reads must not restore cached secrets");
    assert.equal(pop.getEl("allItemsList").children.length, 0, "stale reads must not render credentials while locked");
    assert.equal(pop.bodyEl.classList.contains("vault-locked"), true);
  });

  await test("popup: item ids stay out of rendered HTML and selectors", async () => {
    const pop = createPopupHarness();
    const hostileId = 'id"]><img src=x onerror="alert(1)">';
    const card = await pop.sandbox.createItemCard({
      id: hostileId,
      type: "login",
      title: "Safe title",
      username: "alice",
      password: "secret",
      totp: "JBSWY3DPEHPK3PXP"
    });

    assert.equal(card.dataset.id, hostileId);
    assert.equal(card.innerHTML.includes(hostileId), false, "item ids must not become markup attributes or selectors");
    assert.match(card.innerHTML, /Copy OTP/);
  });

  await test("popup: only explicitly scoped hosts show credentials as site matches", async () => {
    const pop = createPopupHarness();
    vm.runInContext(`
      allItems = [
        { id: "bank", title: "Bank", url: "https://bank.com" },
        { id: "login", title: "Login", url: "https://bank.com", urls: ["https://login.bank.com"] }
      ];
      currentHost = "evil.bank.com";
    `, pop.sandbox);
    await pop.sandbox.renderAllItems("");
    assert.equal(pop.getEl("matchedList").children.length, 0);
    assert.equal(pop.getEl("allItemsList").children.length, 2);

    vm.runInContext('currentHost = "login.bank.com"', pop.sandbox);
    await pop.sandbox.renderAllItems("");
    assert.equal(pop.getEl("matchedList").children.length, 1);
    assert.equal(pop.getEl("allItemsList").children.length, 1);
  });

  await test("autofill: selecting a credential fills TOTP without copying it; explicit copy remains available", async () => {
    const af = createAutofillHarness({ origin: "https://bank.com", href: "https://bank.com/login" });
    const usernameInput = makeMockElement("input");
    usernameInput.type = "email";
    const passwordInput = makeMockElement("input");
    passwordInput.type = "password";
    const otpInput = makeMockElement("input");
    otpInput.autocomplete = "one-time-code";
    af.setQuerySelectorAll((selector) => {
      if (selector.includes("input[type=\"password\"]")) return [passwordInput];
      if (selector.includes("one-time-code")) return [otpInput];
      return [];
    });
    af.setSendMessageResponder((msg, cb) => cb({
      success: true,
      matched: [{ id: "bank", title: "Bank", username: "alice", password: "secret", totp: "JBSWY3DPEHPK3PXP" }]
    }));
    af.exports.toggleDropdown(usernameInput, makeMockElement("button"));
    const dropdown = af.appendedToBody.find(el => el.className === "au1-autofill-dropdown");
    assert.ok(dropdown);
    dropdown.children[0].click();
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(usernameInput.value, "alice");
    assert.equal(passwordInput.value, "secret");
    assert.match(otpInput.value, /^\d{6}$/);
    assert.deepEqual(af.clipboardWrites, [], "selecting a credential must not copy its OTP");

    const pop = createPopupHarness();
    pop.getEl("editTotp").value = "JBSWY3DPEHPK3PXP";
    pop.getEl("btnCopyEditTotp").click();
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(pop.clipboardWrites.length, 1, "an explicit Copy OTP action should write the code");
    assert.match(pop.clipboardWrites[0], /^\d{6}$/);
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

    confirmBtn.click({ isTrusted: false });
    assert.equal(af.sentMessages.length, 0, "Untrusted click must not trigger saveItem");

    af.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "Vault locked" }));
    confirmBtn.click({ isTrusted: true });
    assert.equal(af.sentMessages.length, 1);
    assert.equal(af.sentMessages[0].item.url, "http://localhost:3000");
    const errToast = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(errToast.innerHTML, /Save failed: Vault locked/);

    af.setSendMessageResponder((_msg, cb) => cb({ success: true }));
    confirmBtn.click({ isTrusted: true });
    assert.equal(af.sentMessages.length, 2);
    const okToast = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(okToast.innerHTML, /Password Saved to Au1Password!/);

    af.setRuntimeLastError({ message: "Service worker inactive" });
    af.setSendMessageResponder((_msg, cb) => cb(undefined));
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
    const dd = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(dd.innerHTML, /Service worker inactive/);

    af.setRuntimeLastError(null);
    af.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "Host mismatch <script>" }));
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
    af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
    const ddErr = af.appendedToBody[af.appendedToBody.length - 1];
    assert.match(ddErr.innerHTML, /Host mismatch &lt;script&gt;/);

    const msgListener = af.getOnMessageListener();
    assert.equal(typeof msgListener, "function");
    af.setQuerySelectorAll(() => []);
    const emptyFillResp = await new Promise((resolve) => {
      const ret = msgListener({ action: "fillCredentials", host: "localhost", username: "a", password: "b" }, {}, resolve);
      assert.equal(ret, true);
    });
    assert.equal(emptyFillResp.filled, false);
    assert.match(emptyFillResp.error, /No login fields found on page/);

    const passEl = makeMockElement("input");
    passEl.type = "password";
    af.setQuerySelectorAll((sel) => (sel.includes("password") ? [passEl] : []));
    const mismatchHostResp = await new Promise((resolve) => {
      msgListener({ action: "fillCredentials", host: "evil.localhost", username: "a", password: "must-not-fill" }, {}, resolve);
    });
    assert.equal(mismatchHostResp.filled, false);
    assert.match(mismatchHostResp.error, /website changed/i);
    assert.equal(passEl.value, "", "a credential must not be filled after the page changes host");

    const okFillResp = await new Promise((resolve) => {
      const ret = msgListener({ action: "fillCredentials", host: "localhost", username: "a", password: "secret_pw" }, {}, resolve);
      assert.equal(ret, true);
    });
    assert.equal(okFillResp.filled, true);
    assert.equal(passEl.value, "secret_pw");
  });

  await test("background: Item #29 recovery register/rotate/restore and 10 backup codes stage/activate/cancel/2FA-use never leak secrets", async () => {
    const alicePw = "ExtRecoveryMaster!2026";
    const newAlicePw = "ExtRestoredMaster!2026";
    const recKey1 = await Au1Crypto.generateRecoveryKeyPair();
    const recKey2 = await Au1Crypto.generateRecoveryKeyPair();
    const accountId = "11111111-2222-4333-8444-555555555555";

    let serverState = {
      account_id: accountId,
      username: "alice_ext_rec",
      auth_salt_base64: "",
      auth_proof_base64: "",
      kdf_iterations: 600000,
      envelope: null,
      etag: "etag_rec_1",
      account_version: 1,
      account_etag: "acct_etag_1",
      recovery_generation: 0,
      recovery_enrolled: false,
      recovery_public_key_base64url: null,
      recovery_wrapper: null,
      backup_generation: 0,
      backup_active: false,
      backup_set_id: null,
      backup_keys: new Map(),
      staged_set: null,
      token: "tok_rec_1",
      recovery_token: "rtok_1",
      challenges: new Map(),
      requires_2fa: true
    };

    const fetchCalls = [];
    async function verifySig(pubB64u, msgB64u, sigB64u) {
      const pubRaw = Au1Crypto.base64UrlToBytes(pubB64u, 65);
      const sigRaw = Au1Crypto.base64UrlToBytes(sigB64u, 64);
      const msgRaw = Au1Crypto.base64UrlToBytes(msgB64u);
      const pubKey = await webcrypto.subtle.importKey("raw", pubRaw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pubKey, sigRaw, msgRaw);
    }

    const bg = createBackgroundHarness({ localStore: { serverUrl: "https://au1password.onrender.com" } });
    bg.setFetch(async (url, opts = {}) => {
      const method = (opts.method || "GET").toUpperCase();
      const bodyStr = typeof opts.body === "string" ? opts.body : "";
      fetchCalls.push({ url, method, headers: opts.headers || {}, body: bodyStr });
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      const bump = () => {
        serverState.account_version += 1;
        serverState.account_etag = `acct_etag_${serverState.account_version}`;
      };
      const statePayload = () => ({
        account_id: serverState.account_id,
        account_version: serverState.account_version,
        account_etag: serverState.account_etag,
        recovery_generation: serverState.recovery_generation,
        recovery_enrolled: serverState.recovery_enrolled,
        backup_generation: serverState.backup_generation,
        backup_active: serverState.backup_active
      });

      if (url.endsWith("/api/auth/zk/registration-challenge")) {
        return { ok: true, status: 200, json: async () => ({ success: true, purpose: "registration", account_id: accountId, challenge_id: "22222222-2222-4222-8222-222222222222", nonce_base64url: "nonce1" }) };
      }
      if (url.endsWith("/api/auth/zk/register")) {
        serverState.auth_salt_base64 = body.auth_salt_base64;
        serverState.auth_proof_base64 = body.auth_proof_base64;
        serverState.kdf_iterations = body.kdf_iterations;
        serverState.envelope = body.envelope;
        serverState.recovery_enrolled = true;
        serverState.recovery_generation = 1;
        serverState.recovery_public_key_base64url = body.recovery_public_key_base64url;
        serverState.recovery_wrapper = body.recovery_wrapper;
        return { ok: true, status: 200, json: async () => ({ success: true, token: serverState.token, username: body.username, etag: serverState.etag, ...statePayload() }) };
      }
      if (url.includes("/api/recovery/state")) {
        const activeCount = Array.from(serverState.backup_keys.values()).filter(k => k.status === "active").length;
        return { ok: true, status: 200, json: async () => ({ success: true, backup_remaining_count: activeCount, ...statePayload() }) };
      }
      if (url.endsWith("/api/auth/2fa/status")) {
        return { ok: true, status: 200, json: async () => ({ enabled: true }) };
      }
      if (url.endsWith("/api/recovery/challenge")) {
        const cid = Au1Crypto.randomUuid();
        const msgStr = `chal:${body.purpose}:${cid}`;
        const msgB64u = Au1Crypto.bytesToBase64Url(new TextEncoder().encode(msgStr));
        serverState.challenges.set(cid, { ...body, msgB64u });
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            account_id: accountId,
            generation: serverState.recovery_generation,
            account_version: serverState.account_version,
            account_etag: serverState.account_etag,
            challenge_id: cid,
            nonce_base64url: "n1",
            message_base64url: msgB64u
          })
        };
      }
      if (url.endsWith("/api/recovery/rotate")) {
        const ch = serverState.challenges.get(body.challenge_id);
        const okSig = ch && await verifySig(body.new_recovery_public_key_base64url, ch.msgB64u, body.signature_base64url);
        if (!okSig) return { ok: false, status: 401, json: async () => ({ error: "Bad sig" }) };
        serverState.recovery_generation += 1;
        serverState.recovery_public_key_base64url = body.new_recovery_public_key_base64url;
        serverState.recovery_wrapper = body.new_recovery_wrapper;
        bump();
        return { ok: true, status: 200, json: async () => ({ success: true, ...statePayload() }) };
      }
      if (url.endsWith("/api/backup-codes/stage")) {
        serverState.staged_set = { set_id: body.set_id, codes: new Map(body.codes.map(c => [c.code_id, c.public_key_base64url])) };
        bump();
        return { ok: true, status: 200, json: async () => ({ success: true, set_id: body.set_id, ...statePayload() }) };
      }
      if (url.endsWith("/api/backup-codes/activate")) {
        const ch = serverState.challenges.get(body.challenge_id);
        const pub = serverState.staged_set?.codes.get(body.code_id);
        const okSig = ch && pub && await verifySig(pub, ch.msgB64u, body.signature_base64url);
        if (!okSig) return { ok: false, status: 401, json: async () => ({ error: "Bad backup activate sig" }) };
        serverState.backup_generation += 1;
        serverState.backup_active = true;
        serverState.backup_set_id = body.set_id;
        serverState.backup_keys.clear();
        for (const [k, pk] of serverState.staged_set.codes.entries()) {
          serverState.backup_keys.set(k, { pub: pk, status: "active" });
        }
        serverState.staged_set = null;
        bump();
        return { ok: true, status: 200, json: async () => ({ success: true, set_id: body.set_id, remaining_count: 10, ...statePayload() }) };
      }
      if (url.endsWith("/api/backup-codes/cancel")) {
        serverState.staged_set = null;
        bump();
        return { ok: true, status: 200, json: async () => ({ success: true, ...statePayload() }) };
      }
      if (url.endsWith("/api/auth/zk/prelogin")) {
        return { ok: true, status: 200, json: async () => ({ mode: "zk", auth_salt_base64: serverState.auth_salt_base64, kdf_iterations: serverState.kdf_iterations }) };
      }
      if (url.endsWith("/api/auth/zk/login")) {
        if (body.auth_proof_base64 !== serverState.auth_proof_base64) {
          return { ok: false, status: 401, json: async () => ({ error: "Invalid credentials" }) };
        }
        if (serverState.requires_2fa) {
          return { ok: true, status: 200, json: async () => ({ success: true, requires_2fa: true, temp_token: "tmp_bak_2fa", username: body.username, account_id: accountId }) };
        }
        serverState.token = "tok_post_restore";
        return { ok: true, status: 200, json: async () => ({ success: true, token: serverState.token, username: body.username, account_id: accountId, zk_only: true }) };
      }
      if (url.endsWith("/api/backup-codes/use")) {
        const ch = serverState.challenges.get(body.challenge_id);
        const rec = serverState.backup_keys.get(body.code_id);
        const okSig = ch && rec?.status === "active" && await verifySig(rec.pub, ch.msgB64u, body.signature_base64url);
        if (!okSig) return { ok: false, status: 401, json: async () => ({ error: "Invalid backup code" }) };
        rec.status = "used";
        bump();
        serverState.token = "tok_via_backup";
        const rem = Array.from(serverState.backup_keys.values()).filter(x => x.status === "active").length;
        return { ok: true, status: 200, json: async () => ({ success: true, token: serverState.token, username: serverState.username, account_id: accountId, remaining_count: rem, ...statePayload() }) };
      }
      if (url.endsWith("/api/recovery/verify")) {
        const ch = serverState.challenges.get(body.challenge_id);
        const okSig = ch && await verifySig(serverState.recovery_public_key_base64url, ch.msgB64u, body.signature_base64url);
        if (!okSig) return { ok: false, status: 401, json: async () => ({ error: "Invalid recovery signature" }) };
        return { ok: true, status: 200, json: async () => ({ success: true, recovery_token: serverState.recovery_token, account_id: accountId, account_version: serverState.account_version, account_etag: serverState.account_etag, recovery_generation: serverState.recovery_generation }) };
      }
      if (url.includes("/api/recovery/material")) {
        return { ok: true, status: 200, json: async () => ({ success: true, account_id: accountId, account_version: serverState.account_version, account_etag: serverState.account_etag, recovery_generation: serverState.recovery_generation, envelope: serverState.envelope, recovery_public_key_base64url: serverState.recovery_public_key_base64url, recovery_wrapper: serverState.recovery_wrapper }) };
      }
      if (url.endsWith("/api/recovery/complete")) {
        serverState.auth_salt_base64 = body.new_auth_salt_base64;
        serverState.auth_proof_base64 = body.new_auth_proof_base64;
        serverState.kdf_iterations = body.new_kdf_iterations;
        serverState.envelope = body.new_envelope;
        serverState.recovery_generation += 1;
        serverState.recovery_public_key_base64url = body.recovery_public_key_base64url;
        serverState.recovery_wrapper = body.recovery_wrapper;
        serverState.requires_2fa = false;
        bump();
        return { ok: true, status: 200, json: async () => ({ success: true, ...statePayload() }) };
      }
      if (url.endsWith("/api/vault/blob")) {
        if (method === "GET") return { ok: true, status: 200, json: async () => ({ success: true, envelope: serverState.envelope, etag: serverState.etag, account_id: accountId, mode: "multi_user" }) };
        if (method === "PUT") {
          serverState.envelope = body.envelope;
          serverState.etag = `etag_rec_${++serverState.account_version}`;
          return { ok: true, status: 200, json: async () => ({ success: true, etag: serverState.etag }) };
        }
      }
      if (url.endsWith("/api/vault/lock")) return { ok: true, status: 200, json: async () => ({ locked: true }) };
      throw new Error(`Unhandled URL ${method} ${url}`);
    });

    // 1. ZK register with recoveryKeyString -> save secret item -> rotate recovery to recKey2
    const regRes = (await bg.sendMessage({ action: "register", username: serverState.username, password: alicePw, recoveryKeyString: recKey1.recoveryKeyString })).resp;
    assert.equal(regRes.success, true);
    assert.equal((await bg.sendMessage({ action: "saveItem", item: { id: "rec_ext_1", title: "ExtRecoveryItem", username: "u", password: "ExtItemSecret!1" } })).resp.success, true);
    const rotRes = (await bg.sendMessage({ action: "rotateRecovery", recoveryKeyString: recKey2.recoveryKeyString })).resp;
    assert.equal(rotRes.success, true);

    // 2. Stage -> Cancel -> Stage -> Activate 10 backup codes -> Lock -> Unlock via 2FA backup code
    const stg1 = (await bg.sendMessage({ action: "stageBackupCodes" })).resp;
    assert.equal(stg1.codes.length, 10);
    assert.equal((await bg.sendMessage({ action: "cancelBackupCodes", setId: stg1.set_id })).resp.success, true);
    const stg2 = (await bg.sendMessage({ action: "stageBackupCodes" })).resp;
    assert.equal((await bg.sendMessage({ action: "activateBackupCodes", setId: stg2.set_id, backupCodeString: stg2.codes[0].codeString })).resp.success, true);
    assert.equal((await bg.sendMessage({ action: "lock" })).resp.success, true);

    const ul2fa = (await bg.sendMessage({ action: "unlock", username: serverState.username, password: alicePw })).resp;
    assert.equal(ul2fa.requires_2fa, true);
    const bakUnlock = (await bg.sendMessage({ action: "useBackupCodeAndDecrypt", temp_token: ul2fa.temp_token, account_id: ul2fa.account_id, backup_code: stg2.codes[1].codeString, password: alicePw, username: serverState.username })).resp;
    assert.equal(bakUnlock.success, true);
    assert.equal(bakUnlock.remaining_count, 9);

    // 3. Full recovery restore using recKey2 -> replacement R3 & newAlicePw -> item preserved
    assert.equal((await bg.sendMessage({ action: "lock" })).resp.success, true);
    const recStart = (await bg.sendMessage({ action: "startRecoveryRestore", username: serverState.username, recoveryKeyString: recKey2.recoveryKeyString })).resp;
    assert.equal(recStart.success, true);
    assert.equal(recStart.item_count, 1);
    const recComp = (await bg.sendMessage({ action: "completeRecoveryRestore", newPassword: newAlicePw, replacementVerifyString: recStart.replacementRecoveryKeyString })).resp;
    assert.equal(recComp.success, true);
    assert.equal(recComp.unlocked, true);
    const itemsAfter = (await bg.sendMessage({ action: "getItems" })).resp.items;
    assert.equal(itemsAfter[0].title, "ExtRecoveryItem");

    // Verify ZERO secret leaks on wire or chrome.storage
    const storageSnapshot = JSON.stringify({ local: bg.localStore, session: bg.sessionStore });
    const wireForbidden = [
      alicePw, newAlicePw,
      recKey1.recoveryKeyString, recKey2.recoveryKeyString, recStart.replacementRecoveryKeyString,
      stg2.codes[0].codeString, stg2.codes[1].codeString, "ExtItemSecret!1"
    ];
    for (const secret of wireForbidden) {
      assert.equal(storageSnapshot.includes(secret), false, `Secret leaked into extension storage: ${secret.slice(0, 8)}`);
      for (const call of fetchCalls) {
        assert.equal(call.body.includes(secret), false, `Secret leaked on wire ${call.url}`);
      }
    }
  });

  await test("popup: masked TOTP card, trustworthy failed save retention, duplicate submit lock, <12 signup guard & TH/EN empty states", async () => {
    const pop = createPopupHarness();
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl: "https://au1password.onrender.com" });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      if (msg.action === "getItems") return cb({ success: true, items: [] });
      if (msg.action === "getSyncStatus") return cb({ success: true, data: { gdrive_configured: false } });
      if (msg.action === "getRecoveryState") return cb({ success: true, state: { recovery_enrolled: false, backup_active: false }, twofa_enabled: false });
      return cb({ success: false, error: "Simulated extension save outage" });
    });
    pop.sandbox.loadVaultData();
    await new Promise(resolve => setTimeout(resolve, 40));

    // 1. TOTP card must be masked by default ("••• •••") until explicit Reveal, while keeping Copy OTP
    const card = await pop.sandbox.createItemCard({ id: "masked-1", title: "MaskedBank", username: "alice", password: "pw", totp: "JBSWY3DPEHPK3PXP" }, false, null);
    assert.ok(card.innerHTML.includes("••• •••"), "Popup card TOTP code must be masked by default");
    assert.equal(/\d{3} \d{3}/.test(card.innerHTML), false, "Popup card TOTP plaintext digits must not appear before reveal");
    assert.match(card.innerHTML, /Copy OTP/);

    // 2. Empty vault vs no-results & Thai/English switching
    vm.runInContext('allItems = []; activeCategory = "all";', pop.sandbox);
    await pop.sandbox.renderAllItems("");
    assert.equal(pop.getEl("allItemsList").children[0].dataset.emptyState, "empty-vault");
    await pop.sandbox.renderAllItems("missing_query");
    assert.equal(pop.getEl("allItemsList").children[0].dataset.emptyState, "no-results");
    pop.sandbox.setPopupLanguage("th");
    await pop.sandbox.renderAllItems("missing_query");
    assert.ok(pop.getEl("allItemsList").children[0].innerHTML.includes("ไม่พบรายการ"));
    pop.sandbox.setPopupLanguage("en");

    // 3. Trustworthy failed save preserves drawer inputs and prevents duplicate submit
    pop.sandbox.openItemEditor(null);
    pop.getEl("editTitle").value = "UnsavedExtensionDraft";
    pop.getEl("editUsername").value = "draft@ext.test";
    pop.getEl("editPassword").value = "DraftSecret!99";
    assert.equal(pop.getEl("editTotp").type, "password", "Drawer TOTP secret input must be masked by default");

    let saveCallCount = 0;
    let holdSaveCallback = null;
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "saveItem") {
        saveCallCount += 1;
        holdSaveCallback = () => cb({ success: false, error: "Simulated 503 outage" });
        return;
      }
      cb({ success: true });
    });
    pop.sandbox.handleSaveItem({ preventDefault() {} });
    pop.sandbox.handleSaveItem({ preventDefault() {} }); // duplicate submit must be ignored while saving
    assert.equal(saveCallCount, 1, "Duplicate save submit must be blocked while in-flight");
    holdSaveCallback();
    assert.equal(pop.getEl("itemEditDrawer").style.display, "flex", "Failed extension save must keep editor drawer open");
    assert.equal(pop.getEl("editTitle").value, "UnsavedExtensionDraft", "Failed save must preserve unsaved title");
    assert.equal(pop.getEl("editPassword").value, "DraftSecret!99", "Failed save must preserve unsaved password");
    assert.ok(pop.getEl("drawerActionError").textContent.includes("Simulated 503 outage"));

    // 4. Signup <12 char policy check blocks register IPC
    let regCalled = false;
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "register") regCalled = true;
      cb({ success: false });
    });
    pop.sandbox.setAuthMode("register");
    pop.getEl("popupUsername").value = "shortpwuser";
    pop.getEl("popupMasterPass").value = "tooshort11";
    pop.getEl("popupConfirmPass").value = "tooshort11";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.equal(regCalled, false, "Signup must block master password < 12 chars before sending register");
    assert.match(pop.getEl("popupUnlockError").textContent, /12/);
  });

  await test("popup lock clears stale recovery/backup DOM panels & inputs", async () => {
    const pop = createPopupHarness();
    pop.sandbox.setExtensionLockedState(false);
    assert.equal(pop.getEl("vaultStatusBadge").textContent, "Unlocked");

    pop.getEl("popupSettingsBakList").innerHTML = "<div>au1bc1_secret_backup_code</div>";
    pop.getEl("popupSettingsBakVerifyInput").value = "au1bc1_secret_backup_code";
    pop.getEl("popupSettingsBakStagePanel").style.display = "block";
    pop.getEl("popupSettingsRecDisplay").value = "au1rk1_secret_recovery_key";
    pop.getEl("popupSettingsRecDisplay").type = "text";
    pop.getEl("popupSettingsRecVerifyInput").value = "au1rk1_secret_recovery_key";
    pop.getEl("popupSettingsRecSavedChk").checked = true;
    pop.getEl("popupSettingsRecSetupPanel").style.display = "block";
    pop.getEl("popupRecKeyInput").value = "au1rk1_old_recovery_key";
    pop.getEl("popupRecNewKeyDisplay").value = "au1rk1_replacement_key";
    pop.getEl("popupRecNewKeyVerifyInput").value = "au1rk1_replacement_key";
    pop.getEl("popupRecNewKeySavedChk").checked = true;

    pop.sandbox.setExtensionLockedState(true);
    assert.equal(pop.getEl("popupSettingsBakList").innerHTML, "");
    assert.equal(pop.getEl("popupSettingsBakStagePanel").style.display, "none");
    assert.equal(pop.getEl("popupSettingsBakVerifyInput").value, "");
    assert.equal(pop.getEl("popupSettingsRecDisplay").value, "");
    assert.equal(pop.getEl("popupSettingsRecDisplay").type, "password");
    assert.equal(pop.getEl("popupSettingsRecSetupPanel").style.display, "none");
    assert.equal(pop.getEl("popupSettingsRecVerifyInput").value, "");
    assert.equal(pop.getEl("popupSettingsRecSavedChk").checked, false);
    assert.equal(pop.getEl("popupRecKeyInput").value, "");
    assert.equal(pop.getEl("popupRecNewKeyDisplay").value, "");
    assert.equal(pop.getEl("popupRecNewKeyVerifyInput").value, "");
    assert.equal(pop.getEl("popupRecNewKeySavedChk").checked, false);
  });

  await test("th/en i18n switches popup cards, sync tab, drawer, lock status, and autofill messages", async () => {
    const pop = createPopupHarness();
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getSyncStatus") {
        return cb({
          success: true,
          data: {
            active_provider: "gdrive",
            providers: { gdrive: { connected: true, name: "Google Drive", target_folder: "appDataFolder" } }
          }
        });
      }
      if (msg.action === "lock") return cb({ success: true });
      cb({ success: false, error: "Denied" });
    });

    pop.sandbox.setPopupLanguage("th");
    pop.sandbox.setExtensionLockedState(false);
    assert.equal(pop.getEl("vaultStatusBadge").textContent, "ปลดล็อกแล้ว");

    const loginCard = await pop.sandbox.createItemCard(
      { id: "c-login", type: "login", title: "KBank", username: "u", password: "dup" },
      true,
      new Set(["dup"])
    );
    assert.ok(loginCard.innerHTML.includes("ซ้ำ"), "Reused badge should be Thai in th mode");
    assert.ok(loginCard.innerHTML.includes("กรอก"), "Fill button should be Thai in th mode");
    assert.ok(loginCard.innerHTML.includes("คัดลอก"), "Copy button should be Thai in th mode");

    const noteCard = await pop.sandbox.createItemCard({ id: "c-note", type: "note", title: "SecretNote", notes: "abc" }, false, null);
    assert.ok(noteCard.innerHTML.includes("คัดลอกบันทึก"), "Copy Note should be Thai in th mode");

    const pkCard = await pop.sandbox.createItemCard({ id: "c-pk", type: "passkey", title: "GitHub Passkey", rpId: "github.com" }, false, null);
    assert.ok(pkCard.innerHTML.includes("พาสคีย์"), "Passkey button should be Thai in th mode");

    pop.sandbox.loadSyncStatus(false);
    assert.ok(pop.getEl("syncStatusBadge").textContent.includes("เชื่อมต่อแล้ว"));
    assert.equal(pop.getEl("syncCardTitle").textContent, "ซิงค์ข้อมูลขึ้นคลาวด์อัตโนมัติ");

    pop.getEl("editItemId").value = "c-login";
    pop.sandbox.applyPopupI18n();
    assert.equal(pop.getEl("drawerTitle").textContent, "แก้ไขรายการในคลัง");
    assert.equal(pop.getEl("btnCopyEditUser").textContent, "คัดลอก");

    pop.sandbox.handleLockVault();
    assert.equal(pop.getEl("toast").textContent, "ล็อกคลังแล้ว");

    pop.sandbox.setPopupLanguage("en");
    pop.sandbox.setExtensionLockedState(false);
    assert.equal(pop.getEl("vaultStatusBadge").textContent, "Unlocked");
    assert.equal(pop.getEl("drawerTitle").textContent, "Edit Vault Item");
    pop.sandbox.handleLockVault();
    assert.equal(pop.getEl("toast").textContent, "Vault locked");

    // Autofill content script th/en parity via chrome.storage
    const af = createAutofillHarness({ origin: "https://shop.example", href: "https://shop.example/login" });
    af.chromeMock.storage.local.set({ extLang: "th" });
    af.setSendMessageResponder((_msg, cb) => cb({ success: false, error: "คลังล็อกอยู่" }));
    af.exports.showSmartSaveBanner({ title: "Shop", username: "a@b.c", password: "Secret!123456", host: "shop.example", actionType: "save" });
    const thBanner = af.byId.get("au1-save-banner");
    assert.ok(thBanner.innerHTML.includes("บันทึกรหัสผ่านใน Au1Password?"));
    assert.ok(thBanner.innerHTML.includes("ไม่ใช่ตอนนี้"));
    const listener = af.getOnMessageListener();
    let thFillResp = null;
    await new Promise(resolve => {
      listener({ action: "fillCredentials", host: "other.example" }, {}, (resp) => { thFillResp = resp; resolve(); });
    });
    assert.equal(thFillResp.error, "เว็บไซต์เปลี่ยนแปลงก่อนทำการกรอกอัตโนมัติ");

    af.chromeMock.storage.local.set({ extLang: "en" });
    af.exports.showSmartSaveBanner({ title: "Shop", username: "a@b.c", password: "Secret!123456", host: "shop.example", actionType: "save" });
    const enBanner = af.byId.get("au1-save-banner");
    assert.ok(enBanner.innerHTML.includes("Save Password to Au1Password?"));
    assert.ok(enBanner.innerHTML.includes("Never"));
  });

  await test("autofill: dropdown localizes th/en strings, escapes hostile host, and keeps AU1_AF_I18N parity", async () => {
    const hostileHost = 'evil"><img src=x onerror=alert(1)>.example';
    const af = createAutofillHarness({
      origin: "https://shop.example",
      href: "https://shop.example/login",
      hostname: hostileHost
    });

    const afDict = af.exports.AU1_AF_I18N;
    assert.deepEqual(
      Object.keys(afDict.en).sort(),
      Object.keys(afDict.th).sort(),
      "AU1_AF_I18N.en and AU1_AF_I18N.th must have 100% key parity"
    );

    const openDropdownFresh = () => {
      af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
      const dd = af.appendedToBody[af.appendedToBody.length - 1];
      // Close activeDropdown so next toggleDropdown opens a fresh one
      af.exports.toggleDropdown(makeMockElement("input"), makeMockElement("div"));
      return dd;
    };

    af.chromeMock.storage.local.set({ extLang: "th" });

    // 1. Locked / offline state in Thai
    af.setRuntimeLastError(null);
    af.setSendMessageResponder((_msg, cb) => cb({ success: false }));
    const ddLockedTh = openDropdownFresh();
    assert.equal(ddLockedTh.innerHTML.includes("Vault Locked or Offline"), false, "Locked title must be localized in th");
    assert.equal(ddLockedTh.innerHTML.includes("Open Au1Password extension icon"), false, "Locked detail must be localized in th");
    assert.ok(ddLockedTh.innerHTML.includes("คลังถูกล็อกหรือออฟไลน์"), `Expected Thai locked title, got: ${ddLockedTh.innerHTML}`);
    assert.ok(ddLockedTh.innerHTML.includes("เปิดไอคอนส่วนขยาย Au1Password"), `Expected Thai unlock hint, got: ${ddLockedTh.innerHTML}`);

    // 2. Runtime connection error in Thai with escaped error message
    af.setRuntimeLastError({ message: "<svg onload=alert(1)>" });
    af.setSendMessageResponder((_msg, cb) => cb(undefined));
    const ddConnErrTh = openDropdownFresh();
    assert.equal(ddConnErrTh.innerHTML.includes("Extension Connection Error"), false, "Connection error title must be localized in th");
    assert.ok(ddConnErrTh.innerHTML.includes("&lt;svg onload=alert(1)&gt;"));
    assert.equal(ddConnErrTh.innerHTML.includes("<svg onload"), false);

    // 3. Empty matched items in Thai with hostile host escaped
    af.setRuntimeLastError(null);
    af.setSendMessageResponder((_msg, cb) => cb({ success: true, matched: [] }));
    const ddEmptyTh = openDropdownFresh();
    assert.equal(ddEmptyTh.innerHTML.includes("No logins for"), false, "Empty logins header must be localized in th");
    assert.equal(ddEmptyTh.innerHTML.includes("Add an item in Au1Password with URL"), false, "Empty logins hint must be localized in th");
    assert.equal(ddEmptyTh.innerHTML.includes("<img src=x"), false, "Host must be HTML-escaped in dd.innerHTML");
    assert.ok(ddEmptyTh.innerHTML.includes("&lt;img src=x onerror=alert(1)&gt;.example"), "Escaped host expected in empty dropdown");
    assert.ok(ddEmptyTh.innerHTML.includes("ไม่พบข้อมูลเข้าสู่ระบบสำหรับ"), `Expected Thai no-logins heading, got: ${ddEmptyTh.innerHTML}`);

    // 4. Matched items list header, Untitled, No username in Thai
    af.setSendMessageResponder((_msg, cb) => cb({
      success: true,
      matched: [
        { id: "af-1", title: "", username: "" },
        { id: "af-2", title: "KBank", username: "alice" }
      ]
    }));
    const ddListTh = openDropdownFresh();
    assert.equal(ddListTh.innerHTML.includes("Au1Password Logins (2)"), false, "Dropdown header must be localized in th");
    assert.ok(ddListTh.innerHTML.includes("บัญชี Au1Password (2)"), `Expected Thai logins header, got: ${ddListTh.innerHTML}`);
    const thRowsHtml = ddListTh.children.map(c => c.innerHTML).join("\n");
    assert.equal(thRowsHtml.includes("Untitled"), false, "Untitled fallback must be localized in th");
    assert.equal(thRowsHtml.includes("No username"), false, "No username fallback must be localized in th");
    assert.ok(thRowsHtml.includes("ไม่มีชื่อรายการ"), "Expected Thai untitled fallback");
    assert.ok(thRowsHtml.includes("ไม่มีชื่อผู้ใช้"), "Expected Thai no-username fallback");

    // 5. Switch back to English and verify escaped host & English strings
    af.chromeMock.storage.local.set({ extLang: "en" });
    af.setSendMessageResponder((_msg, cb) => cb({ success: true, matched: [] }));
    const ddEmptyEn = openDropdownFresh();
    assert.ok(ddEmptyEn.innerHTML.includes("No logins for evil&quot;&gt;&lt;img src=x onerror=alert(1)&gt;.example"));
    assert.ok(ddEmptyEn.innerHTML.includes("Add an item in Au1Password with URL containing this domain."));
  });

  await test("popup & web i18n: auto-lock options, status toasts, drawer copy labels & 100% key parity across AU1_AF_I18N, EXT_I18N, and Web I18N", async () => {
    const pop = createPopupHarness();
    const autoLockSel = pop.getEl("settingAutoLockMins");
    autoLockSel.options = ["5", "15", "30", "60", "0"].map(v => {
      const opt = makeMockElement("option");
      opt.value = v;
      opt.textContent = v;
      return opt;
    });

    // Check 100% key parity across all three i18n dictionaries
    const afHarness = createAutofillHarness({ origin: "https://shop.example", href: "https://shop.example/login" });
    const afDict = afHarness.exports.AU1_AF_I18N;
    const extDict = vm.runInContext("EXT_I18N", pop.sandbox);
    const indexHtml = fs.readFileSync(path.join(repoRoot, "app/index.html"), "utf8");
    const webMatch = indexHtml.match(/const I18N = (\{[\s\S]*?\n  \});\n\n  function t\(/);
    assert.ok(webMatch, "Could not locate const I18N in app/index.html");
    const webCtx = {};
    vm.runInNewContext(`this.__WEB_I18N = ${webMatch[1]};`, webCtx);
    const webDict = webCtx.__WEB_I18N;

    for (const [name, dict] of [["AU1_AF_I18N", afDict], ["EXT_I18N", extDict], ["Web I18N", webDict]]) {
      const enKeys = Object.keys(dict.en).sort();
      const thKeys = Object.keys(dict.th).sort();
      assert.deepEqual(enKeys, thKeys, `${name} en/th key mismatch`);
      for (const k of enKeys) {
        assert.ok(typeof dict.en[k] === "string" && dict.en[k].length > 0, `${name}.en.${k} must be non-empty string`);
        assert.ok(typeof dict.th[k] === "string" && dict.th[k].length > 0, `${name}.th.${k} must be non-empty string`);
        const enPlaceholders = (dict.en[k].match(/\{[a-zA-Z0-9_]+\}/g) || []).sort();
        const thPlaceholders = (dict.th[k].match(/\{[a-zA-Z0-9_]+\}/g) || []).sort();
        assert.deepEqual(enPlaceholders, thPlaceholders, `${name}.${k} en/th placeholder mismatch`);
      }
    }

    // 1. Auto-lock select options switch cleanly between th and en
    pop.sandbox.setPopupLanguage("th");
    assert.ok(autoLockSel.options[0].textContent.includes("5 นาที"), `Expected Thai 5-min option, got: ${autoLockSel.options[0].textContent}`);
    assert.ok(autoLockSel.options[1].textContent.includes("15 นาที"), `Expected Thai 15-min default option, got: ${autoLockSel.options[1].textContent}`);
    assert.ok(autoLockSel.options[4].textContent.includes("เบราว์เซอร์"), `Expected Thai restart option, got: ${autoLockSel.options[4].textContent}`);

    pop.sandbox.setPopupLanguage("en");
    assert.equal(autoLockSel.options[0].textContent, "5 minutes");
    assert.equal(autoLockSel.options[1].textContent, "15 minutes (Default)");
    assert.equal(autoLockSel.options[4].textContent, "On browser restart (Never timeout)");

    // 2. Auto-lock, server-URL, session-expired error & drawer copy/generator toasts in Thai
    pop.sandbox.setPopupLanguage("th");
    const toastEl = pop.getEl("toast");

    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "setAutoLockMins") return cb({ success: true, autoLockMins: msg.autoLockMins });
      if (msg.action === "setServerUrl") return cb({ success: true, serverUrl: msg.serverUrl });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      if (msg.action === "getItems") return cb({ success: false });
      return cb({ success: false });
    });

    autoLockSel.value = "30";
    autoLockSel.dispatchEvent({ type: "change" });
    assert.ok(toastEl.textContent.includes("30 นาที"), `Expected Thai auto-lock 30m toast, got: ${toastEl.textContent}`);

    autoLockSel.value = "0";
    autoLockSel.dispatchEvent({ type: "change" });
    assert.ok(toastEl.textContent.includes("เบราว์เซอร์"), `Expected Thai auto-lock restart toast, got: ${toastEl.textContent}`);

    pop.getEl("btnPresetCloud").click();
    assert.ok(toastEl.textContent.includes("Render"), `Expected Thai cloud preset toast, got: ${toastEl.textContent}`);
    assert.equal(toastEl.textContent.includes("Switched to Render Cloud Server"), false);

    pop.getEl("btnPresetLocal").click();
    assert.ok(toastEl.textContent.includes("8765"), `Expected Thai local preset toast, got: ${toastEl.textContent}`);
    assert.equal(toastEl.textContent.includes("Switched to Local Daemon"), false);

    pop.getEl("settingServerUrl").value = "https://vault.example.th";
    pop.getEl("btnSaveServerUrl").click();
    assert.ok(toastEl.textContent.includes("https://vault.example.th") && !toastEl.textContent.includes("Server updated:"), `Expected Thai server updated toast, got: ${toastEl.textContent}`);

    // Failure variants in Thai
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "setAutoLockMins") return cb({ success: false });
      if (msg.action === "setServerUrl") return cb({ success: false });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      if (msg.action === "getItems") return cb({ success: false });
      return cb({ success: false });
    });
    autoLockSel.value = "15";
    autoLockSel.dispatchEvent({ type: "change" });
    assert.equal(toastEl.textContent.includes("Failed to update auto-lock timeout"), false, "Auto-lock error toast must be localized in th");

    pop.getEl("settingServerUrl").value = "https://bad.example.th";
    pop.getEl("btnSaveServerUrl").click();
    assert.equal(toastEl.textContent.includes("Invalid server URL"), false, "Server URL error toast must be localized in th");

    pop.sandbox.loadVaultData();
    assert.equal(pop.getEl("popupUnlockError").textContent.includes("Vault session expired"), false, "Session expired error must be localized in th");

    // Edit drawer copy arguments & Thai mnemonic toast
    pop.getEl("editUsername").value = "";
    pop.getEl("btnCopyEditUser").click();
    assert.ok(toastEl.textContent.includes("ชื่อผู้ใช้"), `Expected Thai Username empty-copy label, got: ${toastEl.textContent}`);

    pop.getEl("editUsername").value = "alice";
    pop.getEl("btnCopyEditUser").click();
    await new Promise(r => setTimeout(r, 10));
    assert.ok(toastEl.textContent.includes("ชื่อผู้ใช้"), `Expected Thai Username copied toast, got: ${toastEl.textContent}`);

    pop.getEl("editPassword").value = "";
    pop.getEl("btnCopyEditPass").click();
    assert.ok(toastEl.textContent.includes("รหัสผ่าน"), `Expected Thai Password empty-copy label, got: ${toastEl.textContent}`);

    pop.getEl("editTotp").value = "JBSWY3DPEHPK3PXP";
    pop.getEl("btnCopyEditTotp").click();
    await new Promise(r => setTimeout(r, 10));
    assert.ok(toastEl.textContent.includes("รหัส 2FA"), `Expected Thai 2FA Code copied toast, got: ${toastEl.textContent}`);

    pop.getEl("btnGenInlinePass").click();
    assert.equal(toastEl.textContent.includes("Generated Thai Mnemonic Password!"), false, "Inline generator toast must be localized in th");

    // Recovery Key copy label in Thai
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "generateRecoveryKeyPair") return cb({ success: true, recoveryKeyString: "au1rk1_testkey12345" });
      return cb({ success: false });
    });
    const recChk = pop.getEl("popupRegWithRecoveryChk");
    recChk.checked = true;
    recChk.dispatchEvent({ type: "change", target: recChk });
    await new Promise(r => setTimeout(r, 20));
    pop.getEl("btnCopyPopupRegRecKey").click();
    await new Promise(r => setTimeout(r, 10));
    assert.equal(toastEl.textContent.includes("Recovery Key"), false, `Expected localized Recovery Key copy label in th, got: ${toastEl.textContent}`);
  });

  await test("background: unsupported_zk_server on 404/405 with zero plaintext fallback + single-user local-session token", async () => {
    const bgSrc = fs.readFileSync(path.join(repoRoot, "extension/background.js"), "utf8");
    assert.equal(/upgrade your account automatically/i.test(bgSrc), false, "Obsolete Web Vault auto-upgrade wording must be removed from background.js");

    // 1. 404 / 405 on /api/auth/zk/prelogin & /api/auth/zk/register -> structured unsupported_zk_server, zero plaintext fallback
    const legacyOnlyCalls = [];
    const bg = createBackgroundHarness({ localStore: { serverUrl: "https://old-render.example" } });
    bg.setFetch(async (url, opts = {}) => {
      legacyOnlyCalls.push({ url, method: opts.method || "GET", headers: opts.headers || {}, body: String(opts.body || "") });
      if (url.endsWith("/api/vault/status")) {
        return { ok: true, status: 200, json: async () => ({ exists: true, user_count: 2, unlocked: false }) };
      }
      if (url.endsWith("/api/auth/zk/prelogin") || url.endsWith("/api/auth/zk/register")) {
        return { ok: false, status: 404, json: async () => ({}) };
      }
      throw new Error(`Unexpected legacy/fallback call: ${url}`);
    });

    const ul404 = (await bg.sendMessage({ action: "unlock", username: "alice", password: "MasterPassword!99" })).resp;
    assert.equal(ul404.success, false);
    assert.equal(ul404.unsupported_zk_server, true);

    const reg404 = (await bg.sendMessage({
      action: "register",
      username: "alice",
      password: "MasterPassword!99",
      confirmPassword: "MasterPassword!99"
    })).resp;
    assert.equal(reg404.success, false);
    assert.equal(reg404.unsupported_zk_server, true);
    assertNoMasterPasswordLeak(legacyOnlyCalls, "MasterPassword!99", "404 non-ZK fail-closed");
    assert.equal(legacyOnlyCalls.some(c => c.url.includes("/api/vault/unlock") || c.url.includes("/api/auth/login")), false);

    // 2. Single-user loopback acquires Bearer token via POST /api/auth/zk/local-session before GET/PUT /api/vault/blob
    const suPw = "SingleUserMaster!2026";
    const suMat = await Au1Crypto.createEmptyEncryptedVault(suPw, 100000);
    let suEnvelope = suMat.envelope;
    const suCalls = [];
    const validLocalTokens = new Set();
    const bgSu = createBackgroundHarness({ localStore: { serverUrl: "http://127.0.0.1:8765" } });
    bgSu.setFetch(async (url, opts = {}) => {
      const method = (opts.method || "GET").toUpperCase();
      const headers = opts.headers || {};
      const bodyStr = String(opts.body || "");
      suCalls.push({ url, method, headers, body: bodyStr });
      if (url.endsWith("/api/vault/status")) {
        return { ok: true, status: 200, json: async () => ({ exists: true, user_count: 0, mode: "single_user", zk_supported: true, unlocked: false }) };
      }
      if (url.endsWith("/api/auth/zk/local-session")) {
        assert.equal(bodyStr.includes(suPw), false, "local-session must never receive password");
        const tok = "local_sess_tok_123";
        validLocalTokens.add(tok);
        return { ok: true, status: 200, json: async () => ({ success: true, token: tok, mode: "single_user", zk_only: true }) };
      }
      if (url.endsWith("/api/vault/blob")) {
        const auth = headers.Authorization || "";
        if (!auth.startsWith("Bearer ") || !validLocalTokens.has(auth.slice(7))) {
          return { ok: false, status: 401, json: async () => ({ error: "Unauthorized: valid session token required" }) };
        }
        if (method === "GET") {
          return { ok: true, status: 200, json: async () => ({ success: true, envelope: suEnvelope, etag: "su_e1", mode: "single_user" }) };
        }
        if (method === "PUT") {
          suEnvelope = JSON.parse(bodyStr).envelope;
          return { ok: true, status: 200, json: async () => ({ success: true, etag: "su_e2" }) };
        }
      }
      throw new Error(`Unexpected single-user URL: ${url}`);
    });

    const suUnlock = (await bgSu.sendMessage({ action: "unlock", username: "", password: suPw })).resp;
    assert.equal(suUnlock.success, true, `Single-user unlock failed: ${suUnlock.error}`);
    assert.ok(suCalls.some(c => c.url.endsWith("/api/auth/zk/local-session")), "Must call /api/auth/zk/local-session");
    const suSave = (await bgSu.sendMessage({
      action: "saveItem",
      item: { title: "Local Item", url: "https://app.test", username: "u", password: "p" }
    })).resp;
    assert.equal(suSave.success, true, "Single-user PUT /api/vault/blob must carry local-session Bearer token");
    assertNoMasterPasswordLeak(suCalls, suPw, "Single-user local-session");
  });

  await test("background: getLoginsForHost {locked:true}, transient pendingLoginSaves TTL/origin/wipe/metadata-only, and openUnlockPopup fallback", async () => {
    const masterPw = "PostLoginMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: masterPw,
      iterations: 100000,
      initialItems: [{ id: "existing_1", title: "App", url: "https://app.example", username: "existing_user", password: "SamePassword!1" }]
    });
    const bg = createBackgroundHarness();
    bg.setFetch(srv.handler);

    const tabSender = { id: bg.chromeMock.runtime.id, url: "https://app.example/login", tab: { id: 55, windowId: 7, url: "https://app.example/login" } };

    // 1. Locked getLoginsForHost returns structured { locked: true }
    const lockedLogins = (await bg.sendMessage({ action: "getLoginsForHost", host: "app.example" }, tabSender)).resp;
    assert.equal(lockedLogins.success, false);
    assert.equal(lockedLogins.locked, true);

    // Spoofed getLoginsForHost does NOT set locked: true
    const spoofLogins = (await bg.sendMessage({ action: "getLoginsForHost", host: "evil.example" }, tabSender)).resp;
    assert.equal(spoofLogins.success, false);
    assert.equal(Boolean(spoofLogins.locked), false);

    // 2. Capture login candidate while locked -> stored ONLY in session, never local; metadata-only getPendingLoginSave
    const capLocked = (await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "newuser@app.example", password: "CapturedSecret!88" }
    }, tabSender)).resp;
    assert.equal(capLocked.success, true);
    assert.equal(capLocked.captured, true);
    assert.equal(JSON.stringify(bg.localStore).includes("CapturedSecret!88"), false, "pendingLoginSaves must NEVER be stored in chrome.storage.local");
    assert.ok(bg.sessionStore.pendingLoginSaves?.["55"], "pendingLoginSaves must live in chrome.storage.session");

    // Metadata-only check while locked: must NOT send password back to content script!
    const metaLocked = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(metaLocked.success, true);
    assert.equal(metaLocked.eligible, true);
    assert.equal(metaLocked.locked, true);
    assert.equal(metaLocked.username, "newuser@app.example");
    assert.equal(metaLocked.password, undefined, "getPendingLoginSave must NEVER return plaintext password");
    assert.equal(JSON.stringify(metaLocked).includes("CapturedSecret!88"), false);

    // Cross-origin tab URL must NEVER receive pending save for app.example
    const crossOriginMeta = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://evil.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://evil.example/dashboard" }
    })).resp;
    assert.equal(crossOriginMeta.eligible, false);

    // commitPendingLoginSave while locked returns { locked: true } and preserves pending entry
    const commitLocked = (await bg.sendMessage({ action: "commitPendingLoginSave" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(commitLocked.success, false);
    assert.equal(commitLocked.locked, true);
    assert.ok(bg.sessionStore.pendingLoginSaves?.["55"]);

    // 3. openUnlockPopup -> action.openPopup rejects -> fallback single windows.create with ?from=dropdown&tabId=55
    const sentTabMessages = [];
    bg.setTabsSendMessage((tabId, msg, cb) => {
      sentTabMessages.push({ tabId, msg });
      if (cb) cb({ ok: true });
    });
    bg.setTabsGet((tabId, cb) => cb({ id: tabId, url: "https://app.example/dashboard", windowId: 7 }));
    bg.setOpenPopup(async () => { throw new Error("No active gesture"); });

    const openPopRes = (await bg.sendMessage({ action: "openUnlockPopup", host: "app.example" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(openPopRes.success, true);
    assert.equal(bg.windowsCreateCalls.length, 1);
    assert.ok(bg.windowsCreateCalls[0].url.includes("popup/popup.html?from=dropdown&tabId=55"));
    assert.equal(bg.windowsCreateCalls[0].type, "popup");
    const createdPopupWinId = bg.windowsCreateCalls[0].id;

    // isExtensionInternalSender accepts ?from=dropdown&tabId=55 while rejecting web/external senders
    const extSenderPopup = {
      id: bg.chromeMock.runtime.id,
      url: `chrome-extension://${bg.chromeMock.runtime.id}/popup/popup.html?from=dropdown&tabId=55`
    };
    const ulRes = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw }, extSenderPopup)).resp;
    assert.equal(ulRes.success, true);
    await new Promise(r => setTimeout(r, 10));
    assert.ok(sentTabMessages.some(m => m.tabId === 55 && m.msg.action === "vaultUnlocked" && m.msg.items === undefined), "Unlock must notify originating tab with secret-free vaultUnlocked");
    assert.ok(bg.windowsRemoveCalls.includes(createdPopupWinId), "Unlock from fallback popup window must close auxiliary window");

    // 4. Commit pending save now that vault is unlocked -> saves to encrypted vault & wipes pendingLoginSaves[55]
    const commitOk = (await bg.sendMessage({ action: "commitPendingLoginSave" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(commitOk.success, true);
    assert.equal(bg.sessionStore.pendingLoginSaves?.["55"], undefined, "pendingLoginSaves entry must be wiped after commit");
    const itemsNow = (await bg.sendMessage({ action: "getItems" }, extSenderPopup)).resp.items;
    assert.ok(itemsNow.some(it => it.username === "newuser@app.example" && it.password === "CapturedSecret!88"));

    // 5. autofill with verified targetTabId works from popup window context
    const savedId = itemsNow.find(it => it.username === "newuser@app.example").id;
    const afTargetRes = (await bg.sendMessage({ action: "autofill", itemId: savedId, targetTabId: 55 }, extSenderPopup)).resp;
    assert.equal(afTargetRes.success, true);
    assert.ok(sentTabMessages.some(m => m.tabId === 55 && m.msg.action === "fillCredentials" && m.msg.username === "newuser@app.example"));

    // 6. Expiry, tabs.onRemoved, tabs.onUpdated, dismiss neverForSite, and clearSessionSecrets wipe
    await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "expire@app.example", password: "ExpireSecret!1" }
    }, tabSender);
    // Force expiry
    bg.sessionStore.pendingLoginSaves["55"].expiresAt = Date.now() - 1000;
    const expiredMeta = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, tabSender)).resp;
    assert.equal(expiredMeta.eligible, false, "Expired candidate must be rejected");
    assert.equal(bg.sessionStore.pendingLoginSaves?.["55"], undefined, "Expired entry must be wiped");

    // tabs.onUpdated triggers checkPendingLoginSave only for matching origin
    await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "nav@app.example", password: "NavSecret!1" }
    }, tabSender);
    sentTabMessages.length = 0;
    await bg.triggerTabUpdated(55, { status: "complete" }, { id: 55, url: "https://foreign.example/x" });
    assert.equal(sentTabMessages.length, 0, "Foreign origin navigation must not receive checkPendingLoginSave");
    await bg.triggerTabUpdated(55, { status: "complete" }, { id: 55, url: "https://app.example/home" });
    assert.ok(sentTabMessages.some(m => m.tabId === 55 && m.msg.action === "checkPendingLoginSave"));

    // tabs.onRemoved wipes entry
    await bg.triggerTabRemoved(55);
    assert.equal(bg.sessionStore.pendingLoginSaves?.["55"], undefined, "tabs.onRemoved must wipe tab pending save");

    // Never for site stores origin boolean only in localStore and blocks subsequent captures
    await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "never@app.example", password: "NeverSecret!1" }
    }, tabSender);
    const neverRes = (await bg.sendMessage({ action: "dismissPendingLoginSave", neverForSite: true }, tabSender)).resp;
    assert.equal(neverRes.success, true);
    assert.deepEqual(JSON.parse(JSON.stringify(bg.localStore.neverSaveOrigins)), { "https://app.example": true });
    assert.equal(JSON.stringify(bg.localStore).includes("NeverSecret!1"), false);
    const ignoredCap = (await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "never@app.example", password: "NeverSecret!1" }
    }, tabSender)).resp;
    assert.equal(ignoredCap.captured, false);

    // clearSessionSecrets on lock wipes pendingLoginSaves
    const tab2Sender = { id: bg.chromeMock.runtime.id, url: "https://other.example/login", tab: { id: 56, windowId: 7, url: "https://other.example/login" } };
    await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "other.example", username: "u2", password: "OtherSecret!2" }
    }, tab2Sender);
    assert.ok(bg.sessionStore.pendingLoginSaves?.["56"]);
    await bg.sendMessage({ action: "lock" }, extSenderPopup);
    assert.equal(bg.sessionStore.pendingLoginSaves, undefined, "lock/clearSessionSecrets must wipe pendingLoginSaves");

    // 7. HIGH-2 regression: requires_2fa: true must preserve pendingLoginSaves, pendingUnlockTab & unlockPopupWindowId until verify2faAndDecrypt
    delete bg.localStore.neverSaveOrigins;
    const srv2fa = await createMockZkServer({ username: "alice2fa", password: "Master2faSecret!26", requires2fa: true });
    bg.setFetch(srv2fa.handler);
    await bg.sendMessage({ action: "setServerUrl", serverUrl: "https://au1password.onrender.com" }, extSenderPopup);
    await bg.sendMessage({
      action: "captureLoginCandidate",
      creds: { host: "app.example", username: "tfa_site_user", password: "SitePassword2fa!9" }
    }, tabSender);
    assert.ok(bg.sessionStore.pendingLoginSaves?.["55"], "pendingLoginSaves must be staged before 2FA unlock");

    sentTabMessages.length = 0;
    bg.windowsCreateCalls.length = 0;
    bg.windowsRemoveCalls.length = 0;
    const open2faPopup = (await bg.sendMessage({ action: "openUnlockPopup", host: "app.example" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(open2faPopup.success, true);
    const popupWin2fa = bg.windowsCreateCalls[0].id;

    const pre2faRes = (await bg.sendMessage({ action: "unlock", username: "alice2fa", password: "Master2faSecret!26" }, extSenderPopup)).resp;
    assert.equal(pre2faRes.success, true);
    assert.equal(pre2faRes.requires_2fa, true);
    assert.equal(bg.sessionStore.vaultKeyB64, undefined, "Vault key must stay cleared while awaiting 2FA");
    assert.ok(bg.sessionStore.pendingLoginSaves?.["55"], "requires_2fa must preserve pendingLoginSaves");
    assert.equal(bg.sessionStore.pendingUnlockTab?.tabId, 55, "requires_2fa must preserve pendingUnlockTab");

    const post2faRes = (await bg.sendMessage({
      action: "verify2faAndDecrypt",
      temp_token: pre2faRes.temp_token,
      totp_code: "654321",
      username: "alice2fa",
      password: "Master2faSecret!26"
    }, extSenderPopup)).resp;
    assert.equal(post2faRes.success, true);
    assert.equal(post2faRes.unlocked, true);
    await new Promise(r => setTimeout(r, 10));
    assert.ok(sentTabMessages.some(m => m.tabId === 55 && m.msg.action === "vaultUnlocked"), "2FA completion must emit vaultUnlocked to pending tab");
    assert.ok(bg.windowsRemoveCalls.includes(popupWin2fa), "2FA completion must close auxiliary popup window");

    const commitAfter2fa = (await bg.sendMessage({ action: "commitPendingLoginSave" }, {
      id: bg.chromeMock.runtime.id,
      url: "https://app.example/dashboard",
      tab: { id: 55, windowId: 7, url: "https://app.example/dashboard" }
    })).resp;
    assert.equal(commitAfter2fa.success, true, "Pending login save must remain committable after 2FA unlock");
    const itemsAfter2fa = (await bg.sendMessage({ action: "getItems" }, extSenderPopup)).resp.items;
    assert.ok(itemsAfter2fa.some(it => it.username === "tfa_site_user" && it.password === "SitePassword2fa!9"));
  });

  await test("popup: locked server switcher, single-user exists=false guidance, hideUnlockNotices clear, unsupported_zk_server, legacy link, and tabId target", async () => {
    const popupHtml = fs.readFileSync(path.join(repoRoot, "extension/popup/popup.html"), "utf8");
    const popupJs = fs.readFileSync(path.join(repoRoot, "extension/popup/popup.js"), "utf8");
    assert.equal(/upgrade your account automatically|sign in once on the web vault/i.test(popupHtml + popupJs), false, "Obsolete Web Vault auto-upgrade wording must be removed");
    assert.equal(/\bonclick\s*=/i.test(popupHtml + popupJs), false, "No inline onclick attributes allowed");
    assert.ok(popupHtml.includes('id="lockedServerSwitchBox"'), "popup.html must include #lockedServerSwitchBox inside #lockedView");
    assert.ok(popupHtml.includes('id="btnLockedPresetCloud"'));
    assert.ok(popupHtml.includes('id="btnLockedPresetLocal"'));
    assert.ok(popupHtml.includes('id="lockedServerUrlInput"'));
    assert.ok(popupHtml.includes('id="btnLockedSaveServerUrl"'));
    assert.ok(popupHtml.includes("?action=migrate-legacy"), "popup.html must point legacy link to /?action=migrate-legacy");

    // 1. ?from=dropdown&tabId=42 resolves tab via chrome.tabs.get and forwards targetTabId on autofill
    const sentMsgs = [];
    const popTab = createPopupHarness({
      locationSearch: "?from=dropdown&tabId=42",
      tabsGetHandler: (tabId, cb) => {
        assert.equal(tabId, 42);
        cb({ id: 42, url: "https://shop.example/signin", windowId: 7 });
      }
    });
    popTab.setSendMessageResponder((msg, cb) => {
      sentMsgs.push(msg);
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl: "https://au1password.onrender.com" });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: true, mode: "multi_user", user_count: 1 } });
      if (msg.action === "getItems") return cb({ success: true, items: [] });
      if (msg.action === "getSyncStatus") return cb({ success: true, data: {} });
      if (msg.action === "getRecoveryState") return cb({ success: true, state: null, twofa_enabled: false });
      if (msg.action === "autofill") return cb({ success: true, data: { filled: true } });
      return cb({ success: false });
    });
    popTab.sandbox.loadVaultData();
    assert.equal(popTab.getEl("activeSiteHost").textContent, "shop.example");
    popTab.sandbox.autofillCredentials("item_1");
    const afMsg = sentMsgs.find(m => m.action === "autofill");
    assert.ok(afMsg, "Expected autofill message");
    assert.equal(afMsg.targetTabId, 42);

    // 2. Locked server switcher & uninitialized local server (user_count=0, exists=false) & unsupported_zk_server & 401 non-enumerating legacy hint
    let currentServer = "https://au1password.onrender.com";
    let statusPayload = { unlocked: false, exists: true, user_count: 2 }; // Old server omitting mode
    const pop = createPopupHarness({ localStorageInitial: { lastUsername: "remembered_alice" } });
    pop.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl: currentServer });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "getStatus") return cb({ success: true, data: statusPayload, serverUrl: currentServer });
      if (msg.action === "setServerUrl") {
        currentServer = msg.serverUrl;
        if (currentServer === "http://127.0.0.1:8765") {
          statusPayload = { unlocked: false, exists: true, user_count: 0, mode: "single_user", zk_supported: true };
        } else {
          statusPayload = { unlocked: false, exists: true, user_count: 2, mode: "multi_user", zk_supported: true };
        }
        return cb({ success: true, serverUrl: currentServer });
      }
      if (msg.action === "unlock") {
        if (currentServer === "https://au1password.onrender.com" && msg.username === "legacy_test") {
          return cb({ success: false, unsupported_zk_server: true, serverUrl: currentServer });
        }
        return cb({ success: false, error: "Invalid username or authentication proof" });
      }
      return cb({ success: false });
    });

    // hideUnlockNotices clears textContent too
    pop.sandbox.showUnlockError("Stale 2FA text");
    assert.equal(pop.getEl("popupUnlockError").textContent, "Stale 2FA text");
    pop.sandbox.hideUnlockNotices();
    assert.equal(pop.getEl("popupUnlockError").textContent, "");
    assert.equal(pop.getEl("popupUnlockError").style.display, "none");

    // unsupported_zk_server error reveals #lockedServerSwitchBox
    pop.sandbox.loadVaultData();
    pop.getEl("popupUsername").value = "legacy_test";
    pop.getEl("popupMasterPass").value = "Pass!12345678";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.ok(pop.getEl("popupUnlockError").textContent.length > 0);
    assert.equal(pop.getEl("lockedServerSwitchBox").style.display, "block", "unsupported_zk_server should expose inline locked server switcher");

    // Switch to Local 8765 while locked -> single-user hides username box
    pop.getEl("btnLockedPresetLocal").click();
    assert.equal(currentServer, "http://127.0.0.1:8765");
    assert.equal(pop.getEl("currentServerLabel").textContent, "http://127.0.0.1:8765");
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "none");
    assert.equal(pop.getEl("rememberedAccountBox").style.display, "none");

    // Custom URL save in locked server switcher
    pop.getEl("lockedServerUrlInput").value = "https://vault.custom.example";
    pop.getEl("btnLockedSaveServerUrl").click();
    assert.equal(currentServer, "https://vault.custom.example");
    assert.equal(pop.getEl("linkLegacyUpgrade").href, "https://vault.custom.example/?action=migrate-legacy");

    // Multi-user 401 failure shows non-enumerating Migrate Legacy Vault link
    pop.getEl("popupUsername").value = "alice";
    pop.getEl("popupMasterPass").value = "WrongPass!123";
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.equal(pop.getEl("legacyUpgradeBox").style.display, "block");
    assert.equal(pop.getEl("linkLegacyUpgrade").href, "https://vault.custom.example/?action=migrate-legacy");

    // Uninitialized local server (user_count=0, exists=false) does NOT enter single-user unlock mode and guides to Create Account
    statusPayload = { unlocked: false, exists: false, user_count: 0, mode: "single_user", zk_supported: true };
    pop.sandbox.loadVaultData();
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "block");
    assert.match(pop.getEl("unlockSubtitle").textContent, /create account/i);

    // Explicit lock followed by switching from single-user to multi-user MUST still refresh server status & restore username box
    statusPayload = { unlocked: false, exists: true, user_count: 0, mode: "single_user", zk_supported: true };
    pop.sandbox.loadVaultData();
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "none");
    pop.sandbox.handleLockVault();
    pop.getEl("btnLockedPresetCloud").click();
    assert.equal(currentServer, "https://au1password.onrender.com");
    assert.equal(pop.getEl("rememberedAccountBox").style.display, "flex");
    pop.getEl("btnSwitchAccount").click();
    assert.equal(pop.getEl("usernameInputWrapper").style.display, "block");

    // 3. LOW-1 regression: Register -> Quick Lock preserves #popupMigrateLegacyRow visibility
    const popReg = createPopupHarness();
    popReg.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getServerUrl") return cb({ success: true, serverUrl: "https://au1password.onrender.com" });
      if (msg.action === "getAutoLockMins") return cb({ success: true, autoLockMins: 15 });
      if (msg.action === "getStatus") return cb({ success: true, data: { unlocked: false, exists: true, user_count: 1, mode: "multi_user" }, serverUrl: "https://au1password.onrender.com" });
      if (msg.action === "register") return cb({ success: true, unlocked: true, data: { username: "reg_alice", items: [] } });
      if (msg.action === "getItems") return cb({ success: true, items: [] });
      if (msg.action === "getSyncStatus") return cb({ success: true, data: {} });
      if (msg.action === "getRecoveryState") return cb({ success: true, state: null, twofa_enabled: false });
      if (msg.action === "lock") return cb({ success: true });
      return cb({ success: false });
    });
    popReg.sandbox.loadVaultData();
    popReg.getEl("btnToggleAuthMode").click();
    assert.equal(popReg.getEl("popupMigrateLegacyRow").style.display, "none");
    popReg.getEl("popupUsername").value = "reg_alice";
    popReg.getEl("popupMasterPass").value = "RegisterStrongPass!2026";
    popReg.getEl("popupConfirmPass").value = "RegisterStrongPass!2026";
    popReg.sandbox.handlePopupUnlock({ preventDefault() {} });
    popReg.getEl("btnQuickLock").click();
    assert.equal(popReg.getEl("popupMigrateLegacyRow").style.display, "block", "Register -> Lock must restore #popupMigrateLegacyRow");
  });

  await test("autofill: interactive locked dropdown CTA (isTrusted), vaultUnlocked live refresh, container capture & metadata-only save banner", async () => {
    const hostileHost = 'app"><img src=x>.example';
    const af = createAutofillHarness({
      origin: "https://app.example",
      href: "https://app.example/login",
      hostname: hostileHost
    });

    const targetInput = makeMockElement("input");
    targetInput.type = "email";
    const targetBadge = makeMockElement("div");

    // 1. Locked dropdown in EN -> shows interactive Sign in / Unlock Au1Password button + escaped host
    let loginsResponder = (_msg, cb) => cb({ success: false, locked: true, error: "Vault is locked" });
    af.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getLoginsForHost") return loginsResponder(msg, cb);
      return cb({ success: true });
    });

    af.exports.toggleDropdown(targetInput, targetBadge);
    const ddLockedEn = af.appendedToBody.filter(el => el.className === "au1-autofill-dropdown").pop();
    assert.ok(ddLockedEn, "Expected locked dropdown");
    const lockedTextEn = ddLockedEn.children.map(c => c.innerHTML || c.textContent).join("\n");
    assert.ok(lockedTextEn.includes("Au1Password is Locked"));
    assert.equal(lockedTextEn.includes("<img src=x>"), false, "Host in locked CTA must be HTML-escaped");
    assert.ok(lockedTextEn.includes("&lt;img src=x&gt;.example"));

    const findUnlockBtn = (root) => {
      for (const ch of root.children || []) {
        if (ch.className === "au1-dd-unlock-btn") return ch;
        const nested = findUnlockBtn(ch);
        if (nested) return nested;
      }
      return null;
    };
    const unlockBtnEn = findUnlockBtn(ddLockedEn);
    assert.ok(unlockBtnEn, "Locked dropdown must render .au1-dd-unlock-btn");

    // Untrusted click must NOT send openUnlockPopup
    const msgsBeforeClick = af.sentMessages.length;
    unlockBtnEn.click({ isTrusted: false });
    assert.equal(af.sentMessages.length, msgsBeforeClick, "Untrusted click on unlock button must be ignored");

    // Trusted click sends openUnlockPopup
    unlockBtnEn.click({ isTrusted: true });
    const openMsg = af.sentMessages.find(m => m.action === "openUnlockPopup");
    assert.ok(openMsg, "Trusted click must send openUnlockPopup");
    assert.equal(openMsg.host, hostileHost);

    // 2. Receiving vaultUnlocked refreshes the open dropdown automatically
    loginsResponder = (_msg, cb) => cb({
      success: true,
      locked: false,
      matched: [{ id: "acc_1", title: "App Login", username: "alice@app.example" }]
    });
    const listener = af.getOnMessageListener();
    listener({ action: "vaultUnlocked" }, {}, () => {});
    const ddRefreshed = af.appendedToBody.filter(el => el.className === "au1-autofill-dropdown").pop();
    assert.notEqual(ddRefreshed, ddLockedEn, "vaultUnlocked must re-render fresh dropdown");
    const refreshedHtml = ddRefreshed.children.map(c => c.innerHTML || "").join("\n");
    assert.ok(refreshedHtml.includes("App Login"), "Refreshed dropdown must display saved login immediately");

    // 3. Thai locked dropdown parity
    af.chromeMock.storage.local.set({ extLang: "th" });
    loginsResponder = (_msg, cb) => cb({ success: false, locked: true, error: "Vault is locked" });
    af.exports.toggleDropdown(targetInput, targetBadge); // close open
    af.exports.toggleDropdown(targetInput, targetBadge); // open fresh in TH
    const ddLockedTh = af.appendedToBody.filter(el => el.className === "au1-autofill-dropdown").pop();
    const unlockBtnTh = findUnlockBtn(ddLockedTh);
    assert.ok(unlockBtnTh.textContent.includes("เข้าสู่ระบบ / ปลดล็อก Au1Password"));

    // 4. Container-aware capture: Continue button captures, Show Password toggle ignored, untrusted ignored
    af.chromeMock.storage.local.set({ extLang: "en" });
    af.sentMessages.length = 0;
    const spaPass = makeMockElement("input");
    spaPass.type = "password";
    spaPass.value = "SpaPass!99";
    const spaUser = makeMockElement("input");
    spaUser.type = "email";
    spaUser.value = "spa@app.example";
    const spaContainer = makeMockElement("div");
    spaContainer.querySelectorAll = (sel) => {
      if (sel.includes('type="password"') && !sel.includes(':not([type="password"])')) return [spaPass];
      if (sel.includes(':not([type="password"])')) return [spaUser];
      return [];
    };

    const togglePwBtn = makeMockElement("button");
    togglePwBtn.type = "button";
    togglePwBtn.setAttribute("aria-label", "Show password");
    togglePwBtn.closest = (sel) => {
      if (sel.includes("button")) return togglePwBtn;
      if (sel.includes("login-card") || sel === "form") return spaContainer;
      return null;
    };
    af.triggerDocumentEvent("click", { isTrusted: true, target: togglePwBtn });
    assert.equal(af.sentMessages.some(m => m.action === "captureLoginCandidate"), false, "Show-password toggle must not capture candidate");

    const continueBtn = makeMockElement("button");
    continueBtn.type = "button";
    continueBtn.innerText = "Continue";
    continueBtn.closest = (sel) => {
      if (sel.includes("button")) return continueBtn;
      if (sel.includes("login-card") || sel === "form") return spaContainer;
      return null;
    };
    af.triggerDocumentEvent("click", { isTrusted: false, target: continueBtn });
    assert.equal(af.sentMessages.some(m => m.action === "captureLoginCandidate"), false, "Untrusted Continue click must not capture");

    af.triggerDocumentEvent("click", { isTrusted: true, target: continueBtn });
    const capMsg = af.sentMessages.find(m => m.action === "captureLoginCandidate");
    assert.ok(capMsg, "Trusted Continue click in credential container must send captureLoginCandidate");
    assert.equal(capMsg.creds.username, "spa@app.example");
    assert.equal(capMsg.creds.password, "SpaPass!99");

    // Revealed password toggle (type="text" + data-au1-pw="true") must still capture password & preserve username
    af.sentMessages.length = 0;
    spaPass.setAttribute("data-au1-pw", "true");
    spaPass.type = "text";
    spaPass.value = "RevealedSpa!88";
    af.triggerDocumentEvent("click", { isTrusted: true, target: continueBtn });
    const capRevealed = af.sentMessages.find(m => m.action === "captureLoginCandidate");
    assert.ok(capRevealed, "Revealed password field with data-au1-pw must still capture on Continue");
    assert.equal(capRevealed.creds.username, "spa@app.example");
    assert.equal(capRevealed.creds.password, "RevealedSpa!88");

    // 5. Metadata-only #au1-save-banner with locked-vault recovery, isTrusted guards & dismiss/never
    af.sentMessages.length = 0;
    let commitLocked = true;
    af.setSendMessageResponder((msg, cb) => {
      if (msg.action === "commitPendingLoginSave") {
        if (commitLocked) return cb({ success: false, locked: true, error: "Vault is locked" });
        return cb({ success: true });
      }
      return cb({ success: true });
    });
    af.exports.showSmartSaveBanner({
      eligible: true,
      actionType: "new",
      host: "app.example",
      username: "spa@app.example",
      title: "App",
      locked: false
    });
    const confirmBtn = af.byId.get("btnConfirmAu1Save");
    const ignoreBtn = af.byId.get("btnIgnoreAu1Save");
    const dismissBtn = af.byId.get("btnDismissAu1Save");

    confirmBtn.click({ isTrusted: false });
    assert.equal(af.sentMessages.length, 0, "Untrusted Save click ignored");

    confirmBtn.click({ isTrusted: true });
    assert.equal(af.sentMessages[0].action, "commitPendingLoginSave");
    const lockedRow = af.byId.get("au1SaveLockedRow");
    assert.equal(lockedRow.style.display, "flex", "Locked commit failure must reveal inline unlock recovery");
    const inlineUnlockBtn = af.byId.get("btnUnlockAu1Save");
    inlineUnlockBtn.click({ isTrusted: true });
    assert.ok(af.sentMessages.some(m => m.action === "openUnlockPopup"));

    ignoreBtn.click({ isTrusted: false });
    assert.equal(af.sentMessages.some(m => m.action === "dismissPendingLoginSave"), false);
    ignoreBtn.click({ isTrusted: true });
    assert.ok(af.sentMessages.some(m => m.action === "dismissPendingLoginSave" && m.neverForSite === true));

    af.exports.showSmartSaveBanner({
      eligible: true,
      actionType: "update",
      host: "app.example",
      username: "spa@app.example",
      title: "App",
      locked: false
    });
    // LOW-2 regression: #btnDismissAu1Save must reject { isTrusted: undefined } and {}
    const dismissBtn2 = af.byId.get("btnDismissAu1Save");
    af.sentMessages.length = 0;
    dismissBtn2.click({ isTrusted: undefined });
    dismissBtn2.click({});
    assert.equal(af.sentMessages.some(m => m.action === "dismissPendingLoginSave"), false, "Dismiss with non-boolean isTrusted must be ignored");
    assert.equal(af.byId.get("au1-save-banner")?.isConnected, true);

    dismissBtn2.click({ isTrusted: true });
    assert.ok(af.sentMessages.some(m => m.action === "dismissPendingLoginSave" && m.neverForSite === false));

    // HIGH-1 regression: overlapping checkAndShowPendingSave during in-flight commitPendingLoginSave must NOT detach #au1-save-banner
    const savedPage = {
      url: "https://app.example/dashboard",
      pathname: "/dashboard"
    };
    assert.ok(savedPage);
    let pendingCommitCb = null;
    let pendingGetSaveCb = null;
    let getSaveCalls = 0;
    af.sentMessages.length = 0;
    af.setSendMessageResponder((msg, cb) => {
      if (msg.action === "getPendingLoginSave") {
        getSaveCalls += 1;
        pendingGetSaveCb = cb;
        return;
      }
      if (msg.action === "commitPendingLoginSave") {
        pendingCommitCb = cb;
        return;
      }
      cb({ success: true });
    });

    // Overlapping checkAndShowPendingSave calls coalesce single-flight
    af.exports.checkAndShowPendingSave("succeeded");
    af.exports.checkAndShowPendingSave("succeeded");
    assert.equal(getSaveCalls, 1, "Concurrent checkAndShowPendingSave must deduplicate single-flight");
    pendingGetSaveCb({
      success: true,
      eligible: true,
      actionType: "new",
      host: "app.example",
      username: "race_user@app.example",
      title: "App",
      locked: false
    });
    const activeBanner = af.byId.get("au1-save-banner");
    assert.ok(activeBanner && activeBanner.isConnected);
    const activeConfirmBtn = af.byId.get("btnConfirmAu1Save");

    // Start in-flight commitPendingLoginSave -> button disabled
    activeConfirmBtn.click({ isTrusted: true });
    assert.equal(activeConfirmBtn.disabled, true, "Save button must be disabled while commitPendingLoginSave is in-flight");
    assert.ok(pendingCommitCb);

    // Trigger duplicate checkPendingLoginSave + showSmartSaveBanner while commit is in-flight
    listener({ action: "checkPendingLoginSave" }, {}, () => {});
    assert.equal(getSaveCalls, 1, "checkPendingLoginSave must not fire while commit is in-flight");
    af.exports.showSmartSaveBanner({
      eligible: true,
      actionType: "new",
      host: "app.example",
      username: "race_user@app.example",
      title: "App",
      locked: false
    });
    assert.equal(af.byId.get("au1-save-banner"), activeBanner, "Active committing banner must NOT be detached or replaced");
    assert.equal(activeBanner.isConnected, true);

    // Finish commit -> writes confirmation to the same connected banner
    pendingCommitCb({ success: true });
    assert.ok(activeBanner.innerHTML.includes("Password Saved"), "Confirmation must render into the active connected banner");

    // Stale in-flight getPendingLoginSave response cannot resurrect dismissed banner
    pendingCommitCb = null;
    activeBanner.remove();
    af.exports.checkAndShowPendingSave("succeeded");
    assert.equal(getSaveCalls, 2);
    const staleCb = pendingGetSaveCb;
    staleCb({
      success: true,
      eligible: true,
      actionType: "new",
      host: "app.example",
      username: "ghost@app.example",
      title: "App",
      locked: false
    });
    const ghostBanner = af.byId.get("au1-save-banner");
    assert.ok(ghostBanner);
    // Re-test dismissal while second getPendingLoginSave is in-flight
    af.exports.checkAndShowPendingSave("succeeded");
    assert.equal(getSaveCalls, 3);
    const secondStaleCb = pendingGetSaveCb;
    af.byId.get("btnDismissAu1Save").click({ isTrusted: true });
    assert.equal(af.byId.get("au1-save-banner") || null, null);
    secondStaleCb({
      success: true,
      eligible: true,
      actionType: "new",
      host: "app.example",
      username: "ghost@app.example",
      title: "App",
      locked: false
    });
    assert.equal(af.byId.get("au1-save-banner") || null, null, "Stale getPendingLoginSave callback after dismiss must NOT resurrect banner");

    // 6. checkPendingLoginSave does not wipe a candidate captured on the same page, and suppresses on visible error / waits on 2FA OTP post-navigation
    af.setSendMessageResponder((_msg, cb) => cb({ success: true }));
    af.sentMessages.length = 0;
    listener({ action: "checkPendingLoginSave" }, {}, () => {});
    assert.equal(af.sentMessages.some(m => m.action === "getPendingLoginSave"), false, "Same-page checkPendingLoginSave after capture must not emit outcome=failed");

    const afPostNav = createAutofillHarness({ origin: "https://app.example", href: "https://app.example/dashboard" });
    const postNavListener = afPostNav.getOnMessageListener();
    const errBox = makeMockElement("div");
    errBox.innerText = "Invalid password";
    const visPass = makeMockElement("input");
    visPass.type = "password";
    afPostNav.setQuerySelectorAll((sel) => {
      if (sel.includes('type="password"') && !sel.includes(':not([type="password"])')) return [visPass];
      if (sel.includes('[role="alert"]')) return [errBox];
      return [];
    });
    postNavListener({ action: "checkPendingLoginSave" }, {}, () => {});
    const failOutcomeMsg = afPostNav.sentMessages.find(m => m.action === "getPendingLoginSave");
    assert.equal(failOutcomeMsg?.outcome, "failed", "Visible password + visible error must report outcome=failed");

    afPostNav.sentMessages.length = 0;
    const visOtp = makeMockElement("input");
    visOtp.autocomplete = "one-time-code";
    afPostNav.setQuerySelectorAll((sel) => {
      if (sel.includes("one-time-code")) return [visOtp];
      return [];
    });
    postNavListener({ action: "checkPendingLoginSave" }, {}, () => {});
    const otpOutcomeMsg = afPostNav.sentMessages.find(m => m.action === "getPendingLoginSave");
    assert.equal(otpOutcomeMsg?.outcome, "pending_2fa", "Missing password + visible OTP must report outcome=pending_2fa");

    // 7. openUnlockPopup calls chrome.action.openPopup first when available (without windows.create)
    const bgOpen = createBackgroundHarness();
    let openPopupCalledWith = null;
    bgOpen.setOpenPopup(async (opts) => { openPopupCalledWith = opts; });
    const primaryOpenRes = (await bgOpen.sendMessage({ action: "openUnlockPopup", host: "app.example" }, {
      id: bgOpen.chromeMock.runtime.id,
      url: "https://app.example/login",
      tab: { id: 88, windowId: 12, url: "https://app.example/login" }
    })).resp;
    assert.equal(primaryOpenRes.success, true);
    assert.equal(primaryOpenRes.launchedVia, "action_popup");
    assert.deepEqual(JSON.parse(JSON.stringify(openPopupCalledWith)), { windowId: 12 });
    assert.equal(bgOpen.windowsCreateCalls.length, 0);

    // Rejects spoofed host / missing tab on openUnlockPopup
    const spoofOpenRes = (await bgOpen.sendMessage({ action: "openUnlockPopup", host: "evil.example" }, {
      id: bgOpen.chromeMock.runtime.id,
      url: "https://app.example/login",
      tab: { id: 88, windowId: 12, url: "https://app.example/login" }
    })).resp;
    assert.equal(spoofOpenRes.success, false);
  });

  await test("background & popup: duplicate-username zk/register with Recovery Key returns username_taken in EN/TH, preserves passwords/Recovery Key, and retry with fresh username succeeds", async () => {
    const takenUsername = "existing_alice";
    const freshUsername = "fresh_alice_2";
    const regPassword = "StrongRegisterPw!2026";
    const issuedChallenges = [];
    const registerCalls = [];

    const bg = createBackgroundHarness({ localStore: { serverUrl: "https://au1password.onrender.com" } });
    bg.setFetch(async (url, opts = {}) => {
      const bodyStr = typeof opts.body === "string" ? opts.body : "";
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      if (url.endsWith("/api/vault/status")) {
        return { ok: true, status: 200, json: async () => ({ exists: true, user_count: 1, mode: "multi_user", zk_supported: true, unlocked: false }) };
      }
      if (url.endsWith("/api/auth/zk/registration-challenge")) {
        const ch = {
          purpose: "registration",
          account_id: Au1Crypto.randomUuid(),
          challenge_id: Au1Crypto.randomUuid(),
          subject: String(body.username || "").trim().toLowerCase(),
          consumed: false
        };
        issuedChallenges.push(ch);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            purpose: "registration",
            account_id: ch.account_id,
            challenge_id: ch.challenge_id,
            nonce_base64url: "nonce_test"
          })
        };
      }
      if (url.endsWith("/api/auth/zk/register")) {
        registerCalls.push(body);
        if (String(body.username || "").toLowerCase() === takenUsername.toLowerCase()) {
          return {
            ok: false,
            status: 409,
            json: async () => ({
              error: `Username '${body.username}' is already taken`,
              code: "username_taken"
            })
          };
        }
        const ch = issuedChallenges.find(c => c.challenge_id === body.registration_challenge_id && c.account_id === body.account_id);
        if (!ch || ch.consumed || ch.subject !== String(body.username || "").toLowerCase()) {
          return { ok: false, status: 409, json: async () => ({ error: "Unable to process recovery request" }) };
        }
        ch.consumed = true;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            token: "tok_reg_fresh_1",
            username: body.username,
            account_id: body.account_id,
            etag: "etag_fresh_1",
            recovery_generation: 1,
            recovery_enrolled: true
          })
        };
      }
      if (url.endsWith("/api/sync/status")) {
        return { ok: true, status: 200, json: async () => ({ active_provider: "local" }) };
      }
      if (url.endsWith("/api/recovery/state")) {
        return { ok: true, status: 200, json: async () => ({ success: true, recovery_enrolled: true, recovery_generation: 1, backup_active: false, backup_remaining_count: 0 }) };
      }
      if (url.endsWith("/api/auth/2fa/status")) {
        return { ok: true, status: 200, json: async () => ({ enabled: false }) };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    // 1. Direct background register with Recovery Key against duplicate username -> structured username_taken
    const kp = await Au1Crypto.generateRecoveryKeyPair();
    if (kp.scalarBytes) kp.scalarBytes.fill(0);
    const dupBgRes = (await bg.sendMessage({
      action: "register",
      username: takenUsername,
      password: regPassword,
      confirmPassword: regPassword,
      recoveryKeyString: kp.recoveryKeyString
    })).resp;
    assert.equal(dupBgRes.success, false);
    assert.equal(dupBgRes.status, 409);
    assert.equal(dupBgRes.code, "username_taken");
    assert.equal(dupBgRes.username_taken, true);
    assert.equal(dupBgRes.username, takenUsername);
    assert.equal(dupBgRes.error.includes("Unable to process recovery request"), false);

    // 2. Generic recovery challenge conflict 409 must NOT be labeled username_taken
    const bgConflict = createBackgroundHarness({ localStore: { serverUrl: "https://au1password.onrender.com" } });
    bgConflict.setFetch(async (url) => {
      if (url.endsWith("/api/auth/zk/register")) {
        return { ok: false, status: 409, json: async () => ({ error: "Unable to process recovery request" }) };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });
    const generic409 = (await bgConflict.sendMessage({
      action: "register",
      username: "any_new_user",
      password: regPassword,
      confirmPassword: regPassword
    })).resp;
    assert.equal(generic409.success, false);
    assert.equal(Boolean(generic409.username_taken), false);
    assert.equal(generic409.error, "Unable to process recovery request");

    // 3. Full Popup -> Background -> Fetch flow: EN + TH duplicate error, password & Recovery Key preserved, edit username -> succeeds on next click
    const pop = createPopupHarness();
    let pendingReplyResolve = null;
    const armReply = (action) => new Promise(resolve => { pendingReplyResolve = { action, resolve }; });
    pop.setSendMessageResponder((msg, cb) => {
      bg.sendMessage(msg).then(({ resp }) => {
        cb(resp);
        if (pendingReplyResolve && pendingReplyResolve.action === msg.action) {
          const r = pendingReplyResolve.resolve;
          pendingReplyResolve = null;
          r(resp);
        }
      }).catch(err => {
        cb({ success: false, error: err.message });
        if (pendingReplyResolve && pendingReplyResolve.action === msg.action) {
          const r = pendingReplyResolve.resolve;
          pendingReplyResolve = null;
          r({ success: false, error: err.message });
        }
      });
    });
    pop.sandbox.loadVaultData();
    await new Promise(resolve => setTimeout(resolve, 20));
    pop.sandbox.setAuthMode("register");

    const recChk = pop.getEl("popupRegWithRecoveryChk");
    recChk.checked = true;
    const waitKeyGen = armReply("generateRecoveryKeyPair");
    recChk.dispatchEvent({ type: "change", target: recChk });
    await waitKeyGen;
    const generatedKey = pop.getEl("popupRegRecoveryDisplay").value;
    assert.ok(generatedKey.startsWith("au1rk1_"), "Expected generated Recovery Key in popup");
    pop.getEl("popupRegRecoverySavedChk").checked = true;
    pop.getEl("popupRegRecoveryVerifyInput").value = generatedKey;

    // Submit duplicate username in EN
    pop.sandbox.setPopupLanguage("en");
    pop.getEl("popupUsername").value = takenUsername;
    pop.getEl("popupMasterPass").value = regPassword;
    pop.getEl("popupConfirmPass").value = regPassword;
    const waitEnDup = armReply("register");
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    await waitEnDup;

    const errEn = pop.getEl("popupUnlockError").textContent;
    assert.ok(errEn.includes(takenUsername), `EN error must mention username, got: ${errEn}`);
    assert.match(errEn, /already taken/i);
    assert.equal(errEn.includes("Unable to process recovery request"), false);
    assert.equal(pop.getEl("legacyUpgradeBox").style.display, "block");
    assert.equal(pop.getEl("linkLegacyUpgrade").href, "https://au1password.onrender.com/?action=migrate-legacy");
    assert.equal(pop.getEl("popupUsername").classList.contains("input-error"), true);
    assert.equal(pop.getEl("popupMasterPass").value, regPassword, "Must preserve password on username_taken failure");
    assert.equal(pop.getEl("popupConfirmPass").value, regPassword, "Must preserve confirm password on username_taken failure");
    assert.equal(pop.getEl("popupRegRecoveryVerifyInput").value, generatedKey, "Must preserve Recovery Key verification on username_taken");

    // Submit duplicate username in TH
    pop.sandbox.setPopupLanguage("th");
    const waitThDup = armReply("register");
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    await waitThDup;
    const errTh = pop.getEl("popupUnlockError").textContent;
    assert.ok(errTh.includes(takenUsername) && errTh.includes("ถูกใช้งานแล้ว"), `Expected Thai username_taken message, got: ${errTh}`);
    assert.equal(errTh.includes("Unable to process recovery request"), false);

    // Edit ONLY username (keep same Recovery Key and passwords) and click Create Account -> succeeds
    pop.sandbox.setPopupLanguage("en");
    pop.getEl("popupUsername").value = freshUsername;
    pop.getEl("popupUsername").dispatchEvent({ type: "input" });
    assert.equal(pop.getEl("popupUsername").classList.contains("input-error"), false);
    assert.equal(pop.getEl("popupUnlockError").style.display, "none");

    const waitFreshOk = armReply("register");
    pop.sandbox.handlePopupUnlock({ preventDefault() {} });
    await waitFreshOk;
    await new Promise(resolve => setTimeout(resolve, 30));

    assert.equal(pop.bodyEl.classList.contains("vault-locked"), false, "Retry with fresh username + same Recovery Key must unlock vault");
    assert.equal(pop.getEl("popupMasterPass").value, "", "Successful register must wipe password input");
    assert.equal(pop.getEl("popupConfirmPass").value, "", "Successful register must wipe confirm password input");
    assert.equal(pop.getEl("popupRegRecoveryVerifyInput").value, "", "Successful register must wipe recovery key verify input");
    assert.equal(issuedChallenges.filter(c => c.subject === freshUsername).length, 1, "Retry must fetch fresh registration-challenge for new username");

    // 4. Pagehide/unload and mode switch wipe preserved passwords after failed register
    const popWipe = createPopupHarness();
    popWipe.setSendMessageResponder((msg, cb) => {
      if (msg.action === "register") {
        return cb({ success: false, status: 409, code: "username_taken", username_taken: true, username: takenUsername, error: "taken" });
      }
      cb({ success: false });
    });
    popWipe.sandbox.setAuthMode("register");
    popWipe.getEl("popupUsername").value = takenUsername;
    popWipe.getEl("popupMasterPass").value = regPassword;
    popWipe.getEl("popupConfirmPass").value = regPassword;
    popWipe.sandbox.handlePopupUnlock({ preventDefault() {} });
    assert.equal(popWipe.getEl("popupMasterPass").value, regPassword);
    popWipe.dispatchWindowEvent("pagehide");
    assert.equal(popWipe.getEl("popupMasterPass").value, "", "pagehide must wipe preserved password");
    assert.equal(popWipe.getEl("popupConfirmPass").value, "", "pagehide must wipe preserved confirm password");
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
