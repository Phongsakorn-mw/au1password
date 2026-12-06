#!/usr/bin/env node
/**
 * Au1Password Extension Property-Based Test Suite (Zero External Dependencies)
 * Executes real extension/background.js, extension/scripts/autofill.js, and
 * extension/popup/popup.js inside isolated Node VM contexts with a seeded PRNG.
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

const DEFAULT_SEED = 0x20261207;
const MASTER_SEED = (() => {
  const raw = process.env.AU1_PROP_SEED;
  if (!raw) return DEFAULT_SEED;
  const parsed = Number(raw);
  return Number.isFinite(parsed) ? (parsed >>> 0) : DEFAULT_SEED;
})();

function createPrng(seed) {
  let a = seed >>> 0;
  function next() {
    a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  return {
    seed: seed >>> 0,
    next,
    int(min, max) {
      return min + Math.floor(next() * (max - min + 1));
    },
    chance(p = 0.5) {
      return next() < p;
    },
    pick(arr) {
      return arr[Math.floor(next() * arr.length)];
    },
    shuffle(arr) {
      const out = arr.slice();
      for (let i = out.length - 1; i > 0; i -= 1) {
        const j = Math.floor(next() * (i + 1));
        const tmp = out[i];
        out[i] = out[j];
        out[j] = tmp;
      }
      return out;
    },
    str(len, alphabet = "abcdefghijklmnopqrstuvwxyz0123456789") {
      let s = "";
      for (let i = 0; i < len; i += 1) {
        s += alphabet[Math.floor(next() * alphabet.length)];
      }
      return s;
    }
  };
}

function makeStorageArea(backingStore) {
  return {
    async get(keys) {
      if (keys === null || keys === undefined) return { ...backingStore };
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
      for (const k of list) delete backingStore[k];
    },
    async clear() {
      for (const k of Object.keys(backingStore)) delete backingStore[k];
    }
  };
}

function createBackgroundHarness({ localStore = {}, sessionStore = {}, initialNow = 1_750_000_000_000 } = {}) {
  let messageListener = null;
  let startupListener = null;
  let alarmListener = null;
  let tabRemovedListener = null;
  let tabUpdatedListener = null;
  let windowRemovedListener = null;
  const alarmsCreated = [];
  const alarmsCleared = [];
  const badgeUpdates = [];
  const windowsMap = new Map();
  let nextWindowId = 900;
  let virtualNow = initialNow;

  class FakeDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(virtualNow);
      else super(...args);
    }
    static now() {
      return virtualNow;
    }
  }

  let fetchHandler = async () => {
    throw new Error("Unexpected fetch call");
  };
  let tabsQueryHandler = (_info, cb) => cb([{ id: 101, url: "https://example.com/login" }]);
  let tabsSendMessageHandler = (_tabId, _msg, cb) => cb({ filled: true });
  let tabsGetHandler = (tabId, cb) => cb({ id: tabId, url: "https://example.com/login", windowId: 1 });
  let openPopupHandler = async () => {};

  const sessionArea = makeStorageArea(sessionStore);
  sessionArea.setAccessLevel = async () => {};

  const chromeMock = {
    runtime: {
      id: "test-extension-id",
      lastError: null,
      getURL(rel) {
        return `chrome-extension://test-extension-id/${String(rel || "").replace(/^\/+/, "")}`;
      },
      onMessage: { addListener(fn) { messageListener = fn; } },
      onStartup: { addListener(fn) { startupListener = fn; } }
    },
    action: {
      setBadgeText(details) { badgeUpdates.push(details); },
      openPopup(opts) { return openPopupHandler(opts); }
    },
    alarms: {
      create(name, info) { alarmsCreated.push({ name, info }); },
      clear(name) { alarmsCleared.push(name); return Promise.resolve(true); },
      onAlarm: { addListener(fn) { alarmListener = fn; } }
    },
    storage: {
      local: makeStorageArea(localStore),
      session: sessionArea
    },
    tabs: {
      query(info, cb) { tabsQueryHandler(info, cb); },
      get(tabId, cb) {
        if (typeof cb === "function") return tabsGetHandler(tabId, cb);
        return new Promise((resolve) => tabsGetHandler(tabId, resolve));
      },
      sendMessage(tabId, msg, cb) { tabsSendMessageHandler(tabId, msg, cb); },
      onUpdated: { addListener(fn) { tabUpdatedListener = fn; } },
      onRemoved: { addListener(fn) { tabRemovedListener = fn; } }
    },
    windows: {
      async update(winId, info) { return { id: winId, ...info }; },
      async get(winId) {
        if (!windowsMap.has(winId)) throw new Error("No window");
        return windowsMap.get(winId);
      },
      async create(opts) {
        const win = { id: nextWindowId++, ...opts };
        windowsMap.set(win.id, win);
        return win;
      },
      async remove(winId) { windowsMap.delete(winId); },
      onRemoved: { addListener(fn) { windowRemovedListener = fn; } }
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
    Date: FakeDate,
    Math: mathProxy,
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    btoa,
    atob,
    ArrayBuffer,
    Uint8Array,
    DataView,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Set,
    Map,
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
      vm.runInContext(fs.readFileSync(resolved, "utf8"), sandbox, { filename: `extension/${relPath}` });
    },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  const cryptoCode = fs.readFileSync(path.join(repoRoot, "extension/scripts/crypto.js"), "utf8");
  vm.runInNewContext(cryptoCode, sandbox, { filename: "extension/scripts/crypto.js" });

  const bgCode = fs.readFileSync(path.join(repoRoot, "extension/background.js"), "utf8");
  vm.runInContext(bgCode, sandbox, { filename: "extension/background.js" });

  function sendMessage(request, sender = {
    id: chromeMock.runtime.id,
    url: `chrome-extension://${chromeMock.runtime.id}/popup/popup.html`
  }) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) reject(new Error(`Timeout waiting for action=${request.action}`));
      }, 5000);
      const ret = messageListener(request, sender, (resp) => {
        settled = true;
        clearTimeout(timer);
        resolve({ resp });
      });
      if (ret !== true) {
        clearTimeout(timer);
        reject(new Error(`onMessage must return true for action=${request.action}`));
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
    getNow: () => virtualNow,
    setNow: (ms) => { virtualNow = ms; },
    advanceTime: (ms) => { virtualNow += ms; },
    setFetch: (fn) => { fetchHandler = fn; },
    setTabsQuery: (fn) => { tabsQueryHandler = fn; },
    setTabsGet: (fn) => { tabsGetHandler = fn; },
    setTabsSendMessage: (fn) => { tabsSendMessageHandler = fn; },
    setOpenPopup: (fn) => { openPopupHandler = fn; },
    triggerAlarm: async (name = "au1_auto_lock") => {
      alarmListener({ name });
      await new Promise((r) => setTimeout(r, 10));
    },
    triggerStartup: async () => {
      startupListener();
      await new Promise((r) => setTimeout(r, 10));
    },
    triggerTabRemoved: async (tabId) => {
      if (tabRemovedListener) {
        tabRemovedListener(tabId);
        await new Promise((r) => setTimeout(r, 10));
      }
    },
    triggerTabUpdated: async (tabId, changeInfo, tab) => {
      if (tabUpdatedListener) {
        tabUpdatedListener(tabId, changeInfo, tab);
        await new Promise((r) => setTimeout(r, 10));
      }
    },
    triggerWindowRemoved: async (winId) => {
      windowsMap.delete(winId);
      if (windowRemovedListener) {
        windowRemovedListener(winId);
        await new Promise((r) => setTimeout(r, 10));
      }
    },
    sendMessage
  };
}

function makeSimpleMockElement(tag = "div", id = "") {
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
      add: (...c) => c.forEach((x) => classes.add(x)),
      remove: (...c) => c.forEach((x) => classes.delete(x)),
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
      for (const fn of listeners[evt.type] || []) fn(evt);
      return true;
    },
    click(evt = { isTrusted: true }) {
      return el.dispatchEvent({ type: "click", stopPropagation() {}, preventDefault() {}, ...evt });
    },
    appendChild(child) { children.push(child); return child; },
    remove() {},
    focus() {},
    select() {},
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    getBoundingClientRect() {
      return { top: 10, left: 10, right: 200, bottom: 42, width: 190, height: 32 };
    },
    children
  };
  Object.defineProperty(el, "innerHTML", {
    get() { return innerHTML; },
    set(value) { innerHTML = String(value); children.length = 0; }
  });
  return el;
}

function createPopupHarness() {
  const elements = new Map();
  const docListeners = {};
  const winListeners = {};
  const localData = {};
  let sendMessageResponder = (_msg, cb) => { if (cb) cb({ success: false }); };
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeSimpleMockElement("div", id));
    return elements.get(id);
  };
  const bodyEl = makeSimpleMockElement("body");
  const documentMock = {
    body: bodyEl,
    activeElement: null,
    readyState: "complete",
    getElementById: getEl,
    createElement: (tag) => makeSimpleMockElement(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener(type, fn) {
      if (!docListeners[type]) docListeners[type] = [];
      docListeners[type].push(fn);
    }
  };
  const windowMock = {
    location: { search: "" },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) { sendMessageResponder(msg, cb); }
      },
      storage: {
        local: {
          get(k, cb) {
            if (cb) cb(typeof k === "string" ? (k in localData ? { [k]: localData[k] } : {}) : { ...localData });
          },
          set(obj) { Object.assign(localData, obj); }
        }
      },
      tabs: { query(_q, cb) { if (cb) cb([]); } }
    },
    open() {},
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
    crypto: webcrypto,
    Math,
    URL,
    URLSearchParams,
    Date,
    Uint32Array,
    Uint8Array,
    ArrayBuffer,
    DataView,
    Set,
    Map,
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
    navigator: { clipboard: { writeText: async () => {} } },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };
  sandbox.self = sandbox;
  const code = fs.readFileSync(path.join(repoRoot, "extension/popup/popup.js"), "utf8");
  vm.runInNewContext(code, sandbox, { filename: "extension/popup/popup.js" });
  for (const fn of docListeners["DOMContentLoaded"] || []) fn();
  return { sandbox, getEl, bodyEl, setSendMessageResponder: (fn) => { sendMessageResponder = fn; } };
}

/**
 * Full DOM + MutationObserver + ResizeObserver + RAF + virtual timer harness for autofill.js.
 * Supports real DOM hierarchy, attribute reflection, style proxy mutations, inner scroll clipping,
 * capture/bubble event propagation, and controllable async IPC callbacks.
 */
function createAutofillDomHarness({
  origin = "https://app.example",
  href = "https://app.example/login",
  hostname = null,
  innerWidth = 1280,
  innerHeight = 800,
  asyncIpc = false
} = {}) {
  const parsedHref = new URL(href);
  let virtualTime = 1_000_000;
  let nextTimerId = 1;
  const timers = new Map();
  let nextRafId = 1;
  const rafQueue = new Map();
  const activeObservers = [];
  const resizeObservers = [];
  const docListeners = { capture: {}, bubble: {} };
  const winListeners = { capture: {}, bubble: {} };
  const storageData = {};
  const storageListeners = [];
  const sentMessages = [];
  const pendingIpc = [];
  let runtimeLastError = null;
  let sendMessageResponder = (_msg, cb) => cb({ success: true, matched: [] });
  let onMessageListener = null;

  function queueMutation(record) {
    for (const obs of activeObservers) {
      if (!obs.target) continue;
      const inSubtree = obs.options.subtree
        ? (obs.target === record.target || isDescendant(obs.target, record.target))
        : obs.target === record.target;
      if (!inSubtree) continue;
      if (record.type === "childList" && obs.options.childList) {
        obs.queue.push(record);
      } else if (record.type === "attributes" && obs.options.attributes) {
        const filter = obs.options.attributeFilter;
        if (!filter || filter.includes(record.attributeName)) {
          obs.queue.push(record);
        }
      }
    }
  }

  function flushMutations() {
    let rounds = 0;
    while (rounds < 20) {
      let delivered = false;
      for (const obs of activeObservers) {
        if (obs.queue.length > 0) {
          const batch = obs.queue.splice(0, obs.queue.length);
          obs.callback(batch, obs);
          delivered = true;
        }
      }
      if (!delivered) break;
      rounds += 1;
    }
  }

  function flushAnimationFrames() {
    const items = Array.from(rafQueue.entries());
    rafQueue.clear();
    for (const [, fn] of items) {
      fn(virtualTime);
    }
  }

  function flushTimers(advanceMs = 250) {
    const targetTime = virtualTime + advanceMs;
    while (true) {
      let nextId = null;
      let nextDue = Infinity;
      for (const [id, entry] of timers.entries()) {
        if (entry.due <= targetTime && entry.due < nextDue) {
          nextDue = entry.due;
          nextId = id;
        }
      }
      if (nextId === null) break;
      const entry = timers.get(nextId);
      virtualTime = Math.max(virtualTime, entry.due);
      if (entry.interval) {
        entry.due = virtualTime + entry.interval;
      } else {
        timers.delete(nextId);
      }
      entry.fn();
    }
    virtualTime = targetTime;
  }

  function flushAll() {
    for (let i = 0; i < 6; i += 1) {
      flushMutations();
      flushTimers(250);
      flushMutations();
      flushAnimationFrames();
    }
  }

  function isDescendant(root, node) {
    let cur = node?.parentElement || null;
    while (cur) {
      if (cur === root) return true;
      cur = cur.parentElement;
    }
    return false;
  }

  function parseSimpleParts(sel) {
    const s = sel.trim();
    const notMatches = [];
    const stripped = s.replace(/:not\(([^)]+)\)/g, (_, inner) => {
      notMatches.push(inner.trim());
      return "";
    });
    const attrMatches = [];
    const withoutAttrs = stripped.replace(/\[([^\]]+)\]/g, (_, inner) => {
      const m = inner.match(/^([a-zA-Z0-9_-]+)(?:(\*?=)(?:"([^"]*)"|'([^']*)'|([^\s\]]+))(?:\s+([iI]))?)?$/);
      if (m) {
        attrMatches.push({
          name: m[1],
          op: m[2] || null,
          val: m[3] ?? m[4] ?? m[5] ?? null,
          ci: Boolean(m[6])
        });
      }
      return "";
    });
    const idMatches = [];
    const withoutIds = withoutAttrs.replace(/#([a-zA-Z0-9_-]+)/g, (_, id) => {
      idMatches.push(id);
      return "";
    });
    const classMatches = [];
    const tag = withoutIds.replace(/\.([a-zA-Z0-9_-]+)/g, (_, cls) => {
      classMatches.push(cls);
      return "";
    }).trim().toLowerCase();
    return { tag, idMatches, classMatches, attrMatches, notMatches };
  }

  function matchesSimpleSelector(el, sel) {
    if (!el || el.nodeType !== 1) return false;
    const { tag, idMatches, classMatches, attrMatches, notMatches } = parseSimpleParts(sel);
    if (tag && tag !== "*" && el.tagName.toLowerCase() !== tag) return false;
    for (const id of idMatches) {
      if (el.id !== id) return false;
    }
    for (const cls of classMatches) {
      if (!el.classList.contains(cls)) return false;
    }
    for (const a of attrMatches) {
      const present = el.hasAttribute(a.name);
      if (!a.op) {
        if (!present) return false;
      } else {
        const raw = el.getAttribute(a.name);
        if (raw === null) return false;
        const left = a.ci ? raw.toLowerCase() : raw;
        const right = a.ci ? String(a.val).toLowerCase() : String(a.val);
        if (a.op === "=" && left !== right) return false;
        if (a.op === "*=" && !left.includes(right)) return false;
      }
    }
    for (const neg of notMatches) {
      if (matchesSimpleSelector(el, neg)) return false;
    }
    return true;
  }

  function matchesSelectorList(el, selector) {
    if (!selector || typeof selector !== "string") return false;
    return selector.split(",").some((part) => matchesSimpleSelector(el, part));
  }

  function collectDescendants(root, selector, out = [], firstOnly = false) {
    for (const ch of root.children) {
      if (matchesSelectorList(ch, selector)) {
        out.push(ch);
        if (firstOnly) return out;
      }
      collectDescendants(ch, selector, out, firstOnly);
      if (firstOnly && out.length > 0) return out;
    }
    return out;
  }

  const documentElement = makeNode("html");
  const bodyEl = makeNode("body");
  documentElement.appendChild(bodyEl);
  bodyEl._isRootConnected = true;

  function recomputeConnected(node, parentConnected) {
    node._connected = Boolean(parentConnected);
    for (const ch of node.children) {
      recomputeConnected(ch, node._connected);
    }
  }

  function makeNode(tag = "div") {
    const attrs = {};
    const styleData = {};
    const listeners = { capture: {}, bubble: {} };
    const children = [];
    let innerHTML = "";
    let classNameStr = "";
    let baseRect = { left: 20, top: 20, width: 200, height: 32 };
    let scrollLeft = 0;
    let scrollTop = 0;
    let contentHeight = 220;

    const el = {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      parentElement: null,
      children,
      dataset: {},
      _connected: false,
      _baseRect: baseRect,
      setBaseRect(r) {
        baseRect = {
          left: r.left ?? baseRect.left,
          top: r.top ?? baseRect.top,
          width: r.width ?? baseRect.width,
          height: r.height ?? baseRect.height
        };
        el._baseRect = baseRect;
      },
      setContentHeight(h) { contentHeight = h; },
      get scrollLeft() { return scrollLeft; },
      set scrollLeft(v) {
        scrollLeft = Number(v) || 0;
        if (el.isConnected) el.dispatchEvent({ type: "scroll", target: el });
      },
      get scrollTop() { return scrollTop; },
      set scrollTop(v) {
        scrollTop = Number(v) || 0;
        if (el.isConnected) el.dispatchEvent({ type: "scroll", target: el });
      },
      get isConnected() {
        return el === bodyEl || el === documentElement ? true : el._connected;
      },
      get firstElementChild() {
        return children.length > 0 ? children[0] : null;
      },
      get id() { return attrs.id || ""; },
      set id(v) { el.setAttribute("id", v); },
      get type() { return attrs.type || ""; },
      set type(v) { el.setAttribute("type", v); },
      get name() { return attrs.name || ""; },
      set name(v) { el.setAttribute("name", v); },
      get placeholder() { return attrs.placeholder || ""; },
      set placeholder(v) { el.setAttribute("placeholder", v); },
      get autocomplete() { return attrs.autocomplete || ""; },
      set autocomplete(v) { el.setAttribute("autocomplete", v); },
      get title() { return attrs.title || ""; },
      set title(v) { el.setAttribute("title", v); },
      value: "",
      textContent: "",
      innerText: "",
      get disabled() { return "disabled" in attrs; },
      set disabled(v) {
        if (v) el.setAttribute("disabled", "");
        else el.removeAttribute("disabled");
      },
      get readOnly() { return "readonly" in attrs; },
      set readOnly(v) {
        if (v) el.setAttribute("readonly", "");
        else el.removeAttribute("readonly");
      },
      get hidden() { return "hidden" in attrs; },
      set hidden(v) {
        if (v) el.setAttribute("hidden", "");
        else el.removeAttribute("hidden");
      },
      get className() { return classNameStr; },
      set className(v) {
        classNameStr = String(v || "").trim();
        attrs.class = classNameStr;
        if (el.isConnected) {
          queueMutation({ type: "attributes", target: el, attributeName: "class" });
        }
      },
      classList: {
        add(...clsList) {
          const cur = new Set(classNameStr ? classNameStr.split(/\s+/) : []);
          clsList.forEach((c) => cur.add(c));
          el.className = Array.from(cur).join(" ");
        },
        remove(...clsList) {
          const cur = new Set(classNameStr ? classNameStr.split(/\s+/) : []);
          clsList.forEach((c) => cur.delete(c));
          el.className = Array.from(cur).join(" ");
        },
        toggle(c, force) {
          const has = el.classList.contains(c);
          if (force === true || (force === undefined && !has)) el.classList.add(c);
          else if (force === false || (force === undefined && has)) el.classList.remove(c);
        },
        contains(c) {
          return classNameStr ? classNameStr.split(/\s+/).includes(c) : false;
        }
      },
      style: new Proxy(styleData, {
        set(target, prop, value) {
          target[prop] = value === null || value === undefined ? "" : String(value);
          if (el.isConnected) {
            queueMutation({ type: "attributes", target: el, attributeName: "style" });
          }
          return true;
        }
      }),
      getAttribute(k) {
        if (k === "class") return classNameStr || null;
        return k in attrs ? attrs[k] : null;
      },
      hasAttribute(k) {
        return k === "class" ? Boolean(classNameStr) : k in attrs;
      },
      setAttribute(k, v) {
        if (k === "class") {
          el.className = v;
          return;
        }
        attrs[k] = String(v);
        if (el.isConnected) {
          queueMutation({ type: "attributes", target: el, attributeName: k });
        }
      },
      removeAttribute(k) {
        if (k === "class") {
          el.className = "";
          return;
        }
        if (k in attrs) {
          delete attrs[k];
          if (el.isConnected) {
            queueMutation({ type: "attributes", target: el, attributeName: k });
          }
        }
      },
      appendChild(child) {
        if (!child) return child;
        if (child.parentElement) {
          child.parentElement.removeChild(child);
        }
        children.push(child);
        child.parentElement = el;
        recomputeConnected(child, el.isConnected);
        if (el.isConnected) {
          queueMutation({ type: "childList", target: el, addedNodes: [child], removedNodes: [] });
        }
        return child;
      },
      removeChild(child) {
        const idx = children.indexOf(child);
        if (idx === -1) return child;
        children.splice(idx, 1);
        const wasConnected = child.isConnected;
        child.parentElement = null;
        recomputeConnected(child, false);
        if (wasConnected) {
          queueMutation({ type: "childList", target: el, addedNodes: [], removedNodes: [child] });
        }
        return child;
      },
      remove() {
        if (el.parentElement) el.parentElement.removeChild(el);
      },
      contains(other) {
        let cur = other;
        while (cur) {
          if (cur === el) return true;
          cur = cur.parentElement;
        }
        return false;
      },
      closest(selector) {
        let cur = el;
        while (cur && cur.nodeType === 1) {
          if (matchesSelectorList(cur, selector)) return cur;
          cur = cur.parentElement;
        }
        return null;
      },
      querySelector(selector) {
        return collectDescendants(el, selector, [], true)[0] || null;
      },
      querySelectorAll(selector) {
        return collectDescendants(el, selector, [], false);
      },
      getBoundingClientRect() {
        if (el.classList.contains("au1-autofill-dropdown")) {
          const maxH = parseFloat(styleData.maxHeight);
          const h = Number.isFinite(maxH) ? Math.min(contentHeight, maxH) : contentHeight;
          const w = parseFloat(styleData.width) || 260;
          const l = parseFloat(styleData.left) || 0;
          const t = parseFloat(styleData.top) || 0;
          return { left: l, top: t, width: w, height: h, right: l + w, bottom: t + h };
        }
        let dx = 0;
        let dy = 0;
        let cur = el.parentElement;
        while (cur) {
          dx -= cur.scrollLeft || 0;
          dy -= cur.scrollTop || 0;
          cur = cur.parentElement;
        }
        const left = baseRect.left + dx;
        const top = baseRect.top + dy;
        return {
          left,
          top,
          width: baseRect.width,
          height: baseRect.height,
          right: left + baseRect.width,
          bottom: top + baseRect.height
        };
      },
      get offsetWidth() {
        if (!el.isConnected || styleData.display === "none") return 0;
        let cur = el.parentElement;
        while (cur) {
          if (cur._styleData?.display === "none") return 0;
          cur = cur.parentElement;
        }
        return el.getBoundingClientRect().width;
      },
      get offsetHeight() {
        if (!el.isConnected || styleData.display === "none") return 0;
        let cur = el.parentElement;
        while (cur) {
          if (cur._styleData?.display === "none") return 0;
          cur = cur.parentElement;
        }
        return el.getBoundingClientRect().height;
      },
      addEventListener(type, fn, opts) {
        const cap = opts === true || Boolean(opts && opts.capture);
        const bucket = cap ? listeners.capture : listeners.bubble;
        if (!bucket[type]) bucket[type] = [];
        bucket[type].push(fn);
      },
      removeEventListener(type, fn, opts) {
        const cap = opts === true || Boolean(opts && opts.capture);
        const bucket = cap ? listeners.capture : listeners.bubble;
        if (bucket[type]) bucket[type] = bucket[type].filter((f) => f !== fn);
      },
      dispatchEvent(rawEvt) {
        let stopped = false;
        const evt = {
          type: rawEvt.type,
          target: rawEvt.target || el,
          isTrusted: rawEvt.isTrusted,
          key: rawEvt.key,
          ...rawEvt,
          stopPropagation() { stopped = true; },
          preventDefault() {}
        };
        const pathNodes = [];
        let cur = el;
        while (cur) {
          pathNodes.unshift(cur);
          cur = cur.parentElement;
        }
        for (const fn of winListeners.capture[evt.type] || []) {
          fn(evt);
        }
        if (stopped) return true;
        for (const fn of docListeners.capture[evt.type] || []) {
          fn(evt);
        }
        if (stopped) return true;
        for (const node of pathNodes) {
          for (const fn of node._listeners.capture[evt.type] || []) fn(evt);
          if (stopped) return true;
        }
        for (let i = pathNodes.length - 1; i >= 0; i -= 1) {
          for (const fn of pathNodes[i]._listeners.bubble[evt.type] || []) fn(evt);
          if (stopped) return true;
        }
        if (!stopped && evt.type !== "scroll") {
          for (const fn of docListeners.bubble[evt.type] || []) fn(evt);
        }
        if (!stopped) {
          for (const fn of winListeners.bubble[evt.type] || []) fn(evt);
        }
        return true;
      },
      click(evt = { isTrusted: true }) {
        return el.dispatchEvent({ type: "click", ...evt });
      },
      focus() {},
      scrollIntoView() {},
      _styleData: styleData,
      _listeners: listeners
    };

    Object.defineProperty(el, "innerHTML", {
      get() { return innerHTML; },
      set(val) {
        innerHTML = String(val);
        for (const ch of children.slice()) {
          el.removeChild(ch);
        }
      }
    });
    return el;
  }

  const documentMock = {
    readyState: "complete",
    hidden: false,
    documentElement,
    body: bodyEl,
    createElement: (tag) => makeNode(tag),
    getElementById: (id) => collectDescendants(documentElement, `#${id}`, [], true)[0] || null,
    querySelector: (sel) => collectDescendants(documentElement, sel, [], true)[0] || null,
    querySelectorAll: (sel) => collectDescendants(documentElement, sel, [], false),
    addEventListener(type, fn, opts) {
      const cap = opts === true || Boolean(opts && opts.capture);
      const bucket = cap ? docListeners.capture : docListeners.bubble;
      if (!bucket[type]) bucket[type] = [];
      bucket[type].push(fn);
    },
    removeEventListener(type, fn, opts) {
      const cap = opts === true || Boolean(opts && opts.capture);
      const bucket = cap ? docListeners.capture : docListeners.bubble;
      if (bucket[type]) bucket[type] = bucket[type].filter((f) => f !== fn);
    }
  };

  let vpWidth = innerWidth;
  let vpHeight = innerHeight;

  const windowMock = {
    location: {
      hostname: hostname ?? parsedHref.hostname,
      port: parsedHref.port,
      protocol: parsedHref.protocol,
      origin,
      href
    },
    get innerWidth() { return vpWidth; },
    set innerWidth(v) { vpWidth = v; },
    get innerHeight() { return vpHeight; },
    set innerHeight(v) { vpHeight = v; },
    chrome: null,
    addEventListener(type, fn, opts) {
      const cap = opts === true || Boolean(opts && opts.capture);
      const bucket = cap ? winListeners.capture : winListeners.bubble;
      if (!bucket[type]) bucket[type] = [];
      bucket[type].push(fn);
    },
    removeEventListener(type, fn, opts) {
      const cap = opts === true || Boolean(opts && opts.capture);
      const bucket = cap ? winListeners.capture : winListeners.bubble;
      if (bucket[type]) bucket[type] = bucket[type].filter((f) => f !== fn);
    },
    getComputedStyle(el) {
      const s = el?._styleData || {};
      return {
        display: s.display ?? "block",
        visibility: s.visibility ?? "visible",
        pointerEvents: s.pointerEvents ?? "auto",
        opacity: s.opacity ?? "1",
        overflowX: s.overflowX ?? "",
        overflowY: s.overflowY ?? "",
        overflow: s.overflow ?? ""
      };
    }
  };
  windowMock.self = windowMock;
  windowMock.top = windowMock;

  const chromeMock = {
    storage: {
      local: {
        get(keys, cb) {
          if (typeof keys === "string") cb({ [keys]: storageData[keys] });
          else if (Array.isArray(keys)) {
            const out = {};
            for (const k of keys) {
              if (k in storageData) out[k] = storageData[k];
            }
            cb(out);
          } else cb({ ...storageData });
        },
        set(obj, cb) {
          const changes = {};
          for (const [k, v] of Object.entries(obj || {})) {
            changes[k] = { oldValue: storageData[k], newValue: v };
            storageData[k] = v;
          }
          storageListeners.forEach((fn) => fn(changes, "local"));
          if (cb) cb();
        }
      },
      onChanged: {
        addListener(fn) { storageListeners.push(fn); }
      }
    },
    runtime: {
      id: "test-extension-id",
      get lastError() { return runtimeLastError; },
      onMessage: { addListener(fn) { onMessageListener = fn; } },
      sendMessage(msg, cb) {
        sentMessages.push(msg);
        if (asyncIpc) {
          pendingIpc.push({ msg, cb });
        } else {
          sendMessageResponder(msg, cb);
        }
      }
    }
  };
  windowMock.chrome = chromeMock;

  class MockMutationObserver {
    constructor(callback) {
      this.callback = callback;
      this.target = null;
      this.options = {};
      this.queue = [];
      activeObservers.push(this);
    }
    observe(target, options) {
      this.target = target;
      this.options = options || {};
    }
    disconnect() {
      this.target = null;
      this.queue.length = 0;
    }
  }

  class MockResizeObserver {
    constructor(callback) {
      this.callback = callback;
      this.targets = new Set();
      resizeObservers.push(this);
    }
    observe(target) { this.targets.add(target); }
    disconnect() { this.targets.clear(); }
  }

  class FakeDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(virtualTime);
      else super(...args);
    }
    static now() { return virtualTime; }
  }

  const sandbox = {
    window: windowMock,
    document: documentMock,
    chrome: chromeMock,
    crypto: webcrypto,
    URL,
    Date: FakeDate,
    Math,
    Event: class Event { constructor(type) { this.type = type; } },
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    MutationObserver: MockMutationObserver,
    ResizeObserver: MockResizeObserver,
    requestAnimationFrame(fn) {
      const id = nextRafId++;
      rafQueue.set(id, fn);
      return id;
    },
    cancelAnimationFrame(id) {
      rafQueue.delete(id);
    },
    setTimeout(fn, delay = 0) {
      const id = nextTimerId++;
      timers.set(id, { fn, due: virtualTime + Math.max(0, Number(delay) || 0), interval: 0 });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    setInterval(fn, delay = 0) {
      const interval = Math.max(1, Number(delay) || 1);
      const id = nextTimerId++;
      timers.set(id, { fn, due: virtualTime + interval, interval });
      return id;
    },
    clearInterval(id) { timers.delete(id); },
    navigator: { clipboard: { writeText: async () => {} } },
    console: { log: () => {}, warn: () => {}, error: () => {} }
  };

  const code = fs.readFileSync(path.join(repoRoot, "extension/scripts/autofill.js"), "utf8");
  const wrapped = code.replace(
    /\}\)\(\);\s*$/,
    "  window.__testExports = { badgeManager, getVisibleInputRect, toggleDropdown, closeDropdown, scanAndInject, showSmartSaveBanner, checkAndShowPendingSave, AU1_AF_I18N, getExtSettings: () => ({ ...extSettings }) };\n})();"
  );
  vm.runInNewContext(wrapped, sandbox, { filename: "extension/scripts/autofill.js" });

  return {
    exports: windowMock.__testExports,
    windowMock,
    documentMock,
    bodyEl,
    chromeMock,
    storageData,
    sentMessages,
    pendingIpc,
    makeNode,
    flushMutations,
    flushTimers,
    flushAnimationFrames,
    flushAll,
    getOnMessageListener: () => onMessageListener,
    setRuntimeLastError(err) { runtimeLastError = err; },
    setSendMessageResponder(fn) { sendMessageResponder = fn; },
    setViewport(w, h) {
      const changed = w !== vpWidth || h !== vpHeight;
      vpWidth = w;
      vpHeight = h;
      windowMock.innerWidth = w;
      windowMock.innerHeight = h;
      if (changed) {
        for (const fn of winListeners.capture["resize"] || []) fn({ type: "resize" });
        for (const fn of winListeners.bubble["resize"] || []) fn({ type: "resize" });
      }
    },
    resolveIpcAt(idx, response, err = null) {
      const [item] = pendingIpc.splice(idx, 1);
      if (!item) return null;
      const prevErr = runtimeLastError;
      runtimeLastError = err;
      try {
        item.cb(response);
      } finally {
        runtimeLastError = prevErr;
      }
      return item.msg;
    },
    triggerWindowEvent(type, evt = {}) {
      for (const fn of winListeners.capture[type] || []) fn({ type, ...evt });
      for (const fn of winListeners.bubble[type] || []) fn({ type, ...evt });
    },
    triggerDocumentEvent(type, evt = {}) {
      for (const fn of docListeners.capture[type] || []) fn({ type, ...evt });
      for (const fn of docListeners.bubble[type] || []) fn({ type, ...evt });
    }
  };
}

/**
 * In-memory mock ZK server supporting PBKDF2 prelogin, login, /api/vault/blob (GET/PUT + ETag/409/401),
 * and vault lock notifications.
 */
async function createMockZkServer({
  username = "alice",
  password = "PropTestMaster!2026",
  iterations = 100000,
  initialItems = [],
  folders = ["Personal", "Work"]
} = {}) {
  const authSaltB64 = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
  const expectedProof = await Au1Crypto.deriveAuthProofBase64(password, authSaltB64, iterations);
  const vaultSalt = Au1Crypto.randomBytes(32);
  const { key } = await Au1Crypto.deriveVaultKeyWithRaw(password, vaultSalt, iterations);
  const kdf = {
    algorithm: "PBKDF2-HMAC-SHA256",
    salt_base64: Au1Crypto.bytesToBase64(vaultSalt),
    iterations
  };
  let currentEnvelope = await Au1Crypto.encryptVaultEnvelope({
    version: 1,
    items: initialItems,
    folders,
    created_at: 1700000000,
    updated_at: 1700000100
  }, key, kdf);
  let currentEtag = "etag_v1";
  let etagCounter = 1;
  let tokenCounter = 1;
  const activeTokens = new Set();
  let force401 = false;

  const handler = async (url, opts = {}) => {
    const method = (opts.method || "GET").toUpperCase();
    const headers = opts.headers || {};
    const bodyStr = typeof opts.body === "string" ? opts.body : "";

    if (force401 && !url.includes("/api/auth/") && !url.endsWith("/api/vault/status")) {
      return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
    }
    if (url.endsWith("/api/vault/status")) {
      return { ok: true, status: 200, json: async () => ({ exists: true, unlocked: false, mode: "multi_user", user_count: 1 }) };
    }
    if (url.endsWith("/api/auth/zk/prelogin")) {
      const req = JSON.parse(bodyStr);
      if (req.username !== username) {
        return { ok: false, status: 401, json: async () => ({ error: "Invalid credentials" }) };
      }
      return { ok: true, status: 200, json: async () => ({ success: true, mode: "zk", auth_salt_base64: authSaltB64, kdf_iterations: iterations }) };
    }
    if (url.endsWith("/api/auth/zk/login")) {
      const req = JSON.parse(bodyStr);
      if (req.username !== username || req.auth_proof_base64 !== expectedProof) {
        return { ok: false, status: 401, json: async () => ({ error: "Invalid credentials" }) };
      }
      const tok = `zk_tok_${++tokenCounter}`;
      activeTokens.add(tok);
      return { ok: true, status: 200, json: async () => ({ success: true, token: tok, session_token: tok, username, zk_only: true }) };
    }
    if (url.endsWith("/api/vault/lock")) {
      const auth = headers.Authorization || "";
      if (auth.startsWith("Bearer ")) activeTokens.delete(auth.slice(7));
      return { ok: true, status: 200, json: async () => ({ success: true }) };
    }
    if (url.endsWith("/api/vault/blob")) {
      const auth = headers.Authorization || "";
      const tok = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      if (!activeTokens.has(tok)) {
        return { ok: false, status: 401, json: async () => ({ error: "Unauthorized" }) };
      }
      if (method === "GET") {
        return { ok: true, status: 200, json: async () => ({ success: true, envelope: currentEnvelope, etag: currentEtag, mode: "multi_user" }) };
      }
      if (method === "PUT") {
        const req = JSON.parse(bodyStr);
        if (req.expected_etag && req.expected_etag !== currentEtag) {
          return { ok: false, status: 409, json: async () => ({ error: "ETag conflict", server_etag: currentEtag }) };
        }
        currentEnvelope = req.envelope;
        currentEtag = `etag_v${++etagCounter}`;
        return { ok: true, status: 200, json: async () => ({ success: true, etag: currentEtag }) };
      }
    }
    throw new Error(`Unhandled URL in mock server: ${method} ${url}`);
  };

  return {
    handler,
    vaultKey: key,
    kdf,
    getCurrentEnvelope: () => currentEnvelope,
    setCurrentEnvelope: (env, etag) => {
      currentEnvelope = env;
      currentEtag = etag;
    },
    setForce401: (v) => { force401 = Boolean(v); }
  };
}

// Reference specification oracle for Property 1
function expectedServerUrlValid(rawInput) {
  if (rawInput === undefined || rawInput === null) return true;
  const trimmed = String(rawInput).trim();
  if (!trimmed || !/^https?:\/\//i.test(trimmed)) return false;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password) return false;
  if (parsed.search || parsed.hash || trimmed.includes("?") || trimmed.includes("#")) return false;
  const host = (parsed.hostname || "").toLowerCase();
  if (!host) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:") {
    return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
  }
  return false;
}

async function runProperty1(rng, stats) {
  const bg = createBackgroundHarness();
  const schemes = ["https://", "http://", "javascript:", "file:///", "data:text/plain,", "ftp://", "ws://", "//", ""];
  const loopbackHosts = ["localhost", "127.0.0.1", "[::1]", "LOCALHOST"];
  const remoteHosts = [
    "vault.example.com", "sub.domain.org", "192.168.1.50", "10.0.0.1", "127.0.0.2",
    "0.0.0.0", "evil.localhost", "localhost.attacker.com", "[::2]", "[2001:db8::1]"
  ];
  const ports = ["", ":80", ":443", ":8765", ":8443"];
  const paths = ["", "/", "/api", "/v1/vault/"];
  const creds = ["", "alice@", "alice:secret@", ":secret@", "user:p@ss@"];
  const queries = ["", "?token=1", "?", "?a=1&b=2"];
  const hashes = ["", "#frag", "#"];
  const malformed = [
    "", "   ", "not a url", "https://", "http://", "https://[bad", "https://bad host.com",
    "https:example.com", "http:localhost:8765", "https://example.com:99999", "javascript:alert(1)"
  ];

  const cases = [];
  // Ensure every boundary category is deterministically covered, then fuzz up to 300 total cases.
  for (const h of loopbackHosts) {
    for (const s of ["http://", "https://"]) {
      cases.push(`${s}${h}${rng.pick(ports)}${rng.pick(paths)}`);
    }
  }
  for (const m of malformed) cases.push(m);

  while (cases.length < 300) {
    const scheme = rng.pick(schemes);
    if (scheme === "javascript:" || scheme === "file:///" || scheme === "data:text/plain,") {
      cases.push(`${scheme}${rng.str(8)}`);
      continue;
    }
    const isLoop = rng.chance(0.35);
    const host = isLoop ? rng.pick(loopbackHosts) : `${rng.str(rng.int(3, 8))}.${rng.pick(["com", "org", "net", "dev"])}`;
    const hostPick = rng.chance(0.4) ? rng.pick(remoteHosts) : host;
    const cred = rng.chance(0.25) ? rng.pick(creds) : "";
    const port = rng.pick(ports);
    const p = rng.pick(paths);
    const q = rng.chance(0.25) ? rng.pick(queries) : "";
    const hash = rng.chance(0.25) ? rng.pick(hashes) : "";
    const leadWs = rng.chance(0.1) ? "  " : "";
    cases.push(`${leadWs}${scheme}${cred}${hostPick}${port}${p}${q}${hash}`);
  }

  let prevServerUrl = "https://au1password.onrender.com";
  for (let i = 0; i < cases.length; i += 1) {
    stats.cases += 1;
    const url = cases[i];
    const expectedOk = expectedServerUrlValid(url);
    const { resp } = await bg.sendMessage({ action: "setServerUrl", serverUrl: url });
    assert.equal(
      resp.success,
      expectedOk,
      `[Prop1 seed=${rng.seed} case=${i}] url=${JSON.stringify(url)} expected=${expectedOk} got=${resp.success} err=${resp.error}`
    );
    if (expectedOk) {
      assert.ok(typeof resp.serverUrl === "string" && !resp.serverUrl.endsWith("/"));
      assert.equal(bg.localStore.serverUrl, resp.serverUrl);
      prevServerUrl = resp.serverUrl;
    } else {
      assert.ok(resp.error, `[Prop1 case=${i}] rejected URL must return error`);
      assert.equal(bg.localStore.serverUrl ?? "https://au1password.onrender.com", prevServerUrl);
    }
  }
  return cases.length;
}

async function runProperty2(rng, stats) {
  const bg = createBackgroundHarness();
  const pop = createPopupHarness();
  const bgMatch = bg.sandbox.itemMatchesHost;
  const popMatch = pop.sandbox.itemMatchesHost;

  const baseDomains = ["google.com", "bank.co.th", "auth.dev", "example.org", "sub.portal.net"];
  const badSuffixes = (d) => [
    `evil${d}`,
    `my-${d}`,
    `${d}.attacker.com`,
    `phish-${d}`,
    `not${d}`
  ];
  const malformedUrls = [
    "", "   ", "://", "not a url", "javascript:alert(1)", "javascript://google.com/%0aalert(1)",
    "file:///etc/passwd", "data:text/html,<script>", "https://", "https://[bad", null, undefined
  ];

  const cases = [];
  // Explicit adversarial boundary pairs first
  for (const d of baseDomains) {
    for (const lookalike of badSuffixes(d)) {
      cases.push({ item: { url: `https://${d}/login` }, pageHost: lookalike, expected: false, label: "lookalike" });
      cases.push({ item: { url: `https://${lookalike}/login` }, pageHost: d, expected: false, label: "reverse-lookalike" });
    }
    cases.push({ item: { url: `https://${d}/login` }, pageHost: `sub.${d}`, expected: false, label: "unapproved-subdomain" });
    cases.push({ item: { url: `https://sub.${d}/login` }, pageHost: d, expected: false, label: "unapproved-parent" });
    cases.push({ item: { url: `https://sub.${d}:8443/a` }, pageHost: `sub.${d}`, expected: true, label: "explicit-subdomain-port" });
    cases.push({ item: { url: `https://${d}`, urls: [`https://login.${d}:9000`] }, pageHost: `login.${d}`, expected: true, label: "urls-array-subdomain" });
    cases.push({ item: { url: `https://${d}`, rpId: `Passkey.${d}` }, pageHost: `passkey.${d}`, expected: true, label: "rpid-case-insensitive" });
    cases.push({ item: { url: `https://${d}@evil.com/login` }, pageHost: d, expected: false, label: "userinfo-spoof" });
  }
  // IPv6 boundary cases
  cases.push({ item: { url: "http://[::1]:8765/login" }, pageHost: "[::1]", expected: true, label: "ipv6-loopback" });
  cases.push({ item: { url: "[::1]:8765" }, pageHost: "[::1]", expected: true, label: "ipv6-schemeless" });
  cases.push({ item: { url: "http://[::1]:8765/login" }, pageHost: "[::2]", expected: false, label: "ipv6-mismatch" });
  cases.push({ item: { url: "https://[2001:0db8::1]:443/app" }, pageHost: "[2001:db8::1]", expected: true, label: "ipv6-canonical" });

  for (const bad of malformedUrls) {
    cases.push({ item: { url: bad }, pageHost: "google.com", expected: false, label: "malformed-item" });
    cases.push({ item: { url: bad }, pageHost: "", expected: false, label: "malformed-empty-host" });
  }

  // Fuzz random domain pairs up to 250 total cases
  while (cases.length < 250) {
    const labelA = rng.str(rng.int(4, 9));
    const labelB = rng.str(rng.int(4, 9));
    const tld = rng.pick(["com", "org", "io", "th", "net"]);
    const domA = `${labelA}.${tld}`;
    const domB = `${labelB}.${tld}`;
    const subA = `${rng.str(4)}.${domA}`;
    const port = rng.chance(0.5) ? `:${rng.int(1000, 9999)}` : "";
    const withScheme = rng.chance(0.8);
    const scheme = rng.chance(0.5) ? "https://" : "http://";
    const pathPart = rng.chance(0.5) ? `/${rng.str(5)}` : "";
    const kind = rng.int(0, 5);

    if (kind === 0) {
      // Exact host match (possibly uppercase in item URL + port)
      const hostRaw = rng.chance(0.3) ? domA.toUpperCase() : domA;
      const itemUrl = `${withScheme ? scheme : ""}${hostRaw}${port}${pathPart}`;
      cases.push({ item: { url: itemUrl }, pageHost: domA, expected: true, label: "rand-exact" });
    } else if (kind === 1) {
      // Lookalike suffix
      const look = `${rng.str(3)}${domA}`;
      cases.push({ item: { url: `https://${domA}${port}` }, pageHost: look, expected: false, label: "rand-suffix-lookalike" });
    } else if (kind === 2) {
      // Unapproved subdomain
      cases.push({ item: { url: `https://${domA}${port}` }, pageHost: subA, expected: false, label: "rand-unapproved-sub" });
    } else if (kind === 3) {
      // Explicitly scoped subdomain via urls[]
      cases.push({ item: { url: `https://${domA}`, urls: [rng.pick(malformedUrls), `https://${subA}${port}`] }, pageHost: subA, expected: true, label: "rand-scoped-sub" });
    } else if (kind === 4) {
      // Unrelated domain
      cases.push({ item: { url: `https://${domA}${port}` }, pageHost: domB, expected: false, label: "rand-unrelated" });
    } else {
      // Malformed / empty URL
      cases.push({ item: { url: rng.pick(malformedUrls) }, pageHost: domA, expected: false, label: "rand-malformed" });
    }
  }

  const counterexamples = [];
  for (let i = 0; i < cases.length; i += 1) {
    stats.cases += 1;
    const c = cases[i];
    const bgActual = bgMatch(c.item, c.pageHost);
    const popActual = popMatch(c.item, c.pageHost);
    if (bgActual !== c.expected || popActual !== c.expected) {
      counterexamples.push(
        `case=${i} (${c.label}) item=${JSON.stringify(c.item)} pageHost=${JSON.stringify(c.pageHost)} bg=${bgActual} popup=${popActual} expected=${c.expected}`
      );
    }
  }
  if (counterexamples.length > 0) {
    assert.fail(
      `[Prop2 seed=${rng.seed}] ${counterexamples.length}/${cases.length} host-scoping counterexample(s); first: ${counterexamples[0]}`
    );
  }
  return cases.length;
}

async function runProperty3(rng, stats) {
  const af = createAutofillDomHarness({ innerWidth: 1200, innerHeight: 800 });
  const { badgeManager } = af.exports;
  const scrollContainer = af.makeNode("div");
  scrollContainer.setBaseRect({ left: 40, top: 80, width: 400, height: 300 });
  scrollContainer.style.overflowY = "auto";
  af.bodyEl.appendChild(scrollContainer);

  const tracked = [];

  function createLoginField(idx) {
    const parent = af.makeNode("div");
    parent.setBaseRect({ left: 60, top: 100 + (idx % 4) * 50, width: 320, height: 42 });
    const input = af.makeNode("input");
    input.type = rng.pick(["password", "email"]);
    input.id = `field_${idx}`;
    input.setBaseRect({ left: 70, top: 105 + (idx % 4) * 50, width: 220, height: 32 });
    parent.appendChild(input);
    const inScroll = rng.chance(0.4);
    if (inScroll && scrollContainer.scrollTop !== 0) {
      scrollContainer.scrollTop = 0;
      for (const r of tracked) {
        if (r.inScroll) r.scrolledOut = false;
      }
    }
    const hostParent = inScroll ? scrollContainer : af.bodyEl;
    hostParent.appendChild(parent);
    const rec = {
      input,
      parent,
      hostParent,
      inScroll,
      baseTop: 105 + (idx % 4) * 50,
      baseLeft: 70,
      hiddenBy: "none",
      disabled: false,
      readOnly: false,
      edgeOff: null,
      scrolledOut: false,
      detached: false
    };
    tracked.push(rec);
    return rec;
  }

  function isExpectedVisible(rec) {
    if (rec.detached || !rec.input.isConnected) return false;
    if (rec.disabled || rec.readOnly) return false;
    if (rec.hiddenBy !== "none") return false;
    if (rec.edgeOff !== null) return false;
    if (rec.inScroll && rec.scrolledOut) return false;
    return true;
  }

  function applyVisibilityProps(rec) {
    rec.input.style.display = rec.hiddenBy === "display" ? "none" : "block";
    rec.input.style.visibility = rec.hiddenBy === "visibility"
      ? "hidden"
      : (rec.hiddenBy === "visibility-collapse" ? "collapse" : "visible");
    rec.input.style.opacity = rec.hiddenBy === "opacity"
      ? "0"
      : (rec.hiddenBy === "opacity-low" ? "0.05" : "1");
    rec.input.style.pointerEvents = rec.hiddenBy === "pointer-none" ? "none" : "auto";
    rec.parent.style.display = rec.hiddenBy === "ancestor-display" ? "none" : "block";
    rec.parent.style.opacity = rec.hiddenBy === "ancestor-opacity" ? "0" : "1";
    rec.input.disabled = rec.disabled;
    rec.input.readOnly = rec.readOnly;
    let left = rec.baseLeft;
    let top = rec.baseTop;
    if (rec.edgeOff === "left") left = -300;
    else if (rec.edgeOff === "right") left = 1300;
    else if (rec.edgeOff === "top") top = -100;
    else if (rec.edgeOff === "bottom") top = 900;
    rec.input.setBaseRect({ left, top, width: 220, height: 32 });
    rec.parent.setBaseRect({ left, top: top - 4, width: 320, height: 40 });
    rec.input.style.left = `${left}px`;
    rec.input.style.top = `${top}px`;
    if (rec.edgeOff !== null) {
      af.triggerWindowEvent("scroll", { target: af.documentMock });
    }
  }

  function assertBadgeInvariants(stepIdx, actionName) {
    const showIcon = af.exports.getExtSettings().showAutofillIcon;
    const domBadges = af.documentMock.querySelectorAll(".au1-field-badge");
    const entryBadges = new Set();
    for (const rec of tracked) {
      const entry = badgeManager.entries.get(rec.input);
      if (entry) entryBadges.add(entry.badge);
    }

    // 1. Zero orphaned .au1-field-badge elements in document.body for disconnected inputs
    for (const b of domBadges) {
      assert.equal(entryBadges.has(b), true, `[Prop3 seed=${rng.seed} step=${stepIdx} ${actionName}] orphaned .au1-field-badge in DOM`);
    }
    for (const [inp, entry] of badgeManager.entries.entries()) {
      assert.equal(inp.isConnected, true, `[Prop3 step=${stepIdx} ${actionName}] disconnected input left in BadgeManager`);
      assert.equal(entry.badge.isConnected, true, `[Prop3 step=${stepIdx} ${actionName}] disconnected badge left in BadgeManager`);
    }

    // 2 & 3. Connected visible badged inputs + detached data-au1-injected cleared
    for (const rec of tracked) {
      if (rec.detached) {
        assert.equal(rec.input.hasAttribute("data-au1-injected"), false, `[Prop3 step=${stepIdx} ${actionName}] detached input retained data-au1-injected`);
        assert.equal(badgeManager.has(rec.input), false, `[Prop3 step=${stepIdx} ${actionName}] detached input still tracked in BadgeManager`);
        continue;
      }
      const entry = badgeManager.entries.get(rec.input);
      const shouldBeVisible = isExpectedVisible(rec);
      if (!showIcon) {
        assert.equal(Boolean(entry), false, `[Prop3 step=${stepIdx} ${actionName}] badge exists while showAutofillIcon=false`);
        assert.equal(rec.input.hasAttribute("data-au1-injected"), false);
      } else if (shouldBeVisible) {
        assert.ok(entry, `[Prop3 step=${stepIdx} ${actionName}] connected visible login input missing badge`);
        assert.equal(entry.badge.style.display, "flex", `[Prop3 step=${stepIdx} ${actionName}] badge should be visible (flex)`);
        assert.equal(rec.input.getAttribute("data-au1-injected"), "true");
      } else if (entry) {
        assert.equal(entry.badge.style.display, "none", `[Prop3 step=${stepIdx} ${actionName}] hidden/offscreen input must hide badge`);
      }
    }
  }

  // Seed initial inputs
  createLoginField(0);
  createLoginField(1);
  af.flushAll();
  assertBadgeInvariants(0, "init");

  const transitions = 180;
  for (let step = 1; step <= transitions; step += 1) {
    const active = tracked.filter((r) => !r.detached);
    const detached = tracked.filter((r) => r.detached);
    const opRoll = rng.int(0, 10);
    let actionName = "";

    if (opRoll <= 1 && tracked.length < 10) {
      actionName = "mount";
      createLoginField(tracked.length);
    } else if (opRoll === 2 && active.length > 0) {
      actionName = "unmount";
      const rec = rng.pick(active);
      rec.parent.remove();
      rec.detached = true;
      // Verify immediate MutationObserver cleanup upon removedNodes before timer/RAF
      af.flushMutations();
      assert.equal(rec.input.hasAttribute("data-au1-injected"), false, `[Prop3 step=${step}] MutationObserver removedNodes must clear data-au1-injected immediately`);
      assert.equal(badgeManager.has(rec.input), false, `[Prop3 step=${step}] MutationObserver removedNodes must prune BadgeManager immediately`);
    } else if (opRoll === 3 && detached.length > 0) {
      actionName = "reattach";
      const rec = rng.pick(detached);
      rec.detached = false;
      rec.hiddenBy = "none";
      rec.disabled = false;
      rec.readOnly = false;
      rec.edgeOff = null;
      if (rec.inScroll && scrollContainer.scrollTop !== 0) {
        scrollContainer.scrollTop = 0;
        for (const r of tracked) {
          if (r.inScroll) r.scrolledOut = false;
        }
      }
      rec.scrolledOut = false;
      applyVisibilityProps(rec);
      rec.hostParent.appendChild(rec.parent);
    } else if (opRoll <= 5 && active.length > 0) {
      const rec = rng.pick(active);
      const mode = rng.pick(["none", "display", "visibility", "visibility-collapse", "opacity", "opacity-low", "pointer-none", "ancestor-display", "ancestor-opacity"]);
      actionName = `hide:${mode}`;
      rec.hiddenBy = mode;
      applyVisibilityProps(rec);
    } else if (opRoll === 6 && active.length > 0) {
      const rec = rng.pick(active);
      const subRoll = rng.int(0, 2);
      if (subRoll === 0) {
        rec.disabled = !rec.disabled;
        actionName = `disabled=${rec.disabled}`;
      } else if (subRoll === 1) {
        rec.readOnly = !rec.readOnly;
        actionName = `readOnly=${rec.readOnly}`;
      } else if (rec.input.type === "password" && rec.input.hasAttribute("data-au1-injected")) {
        rec.input.type = "text";
        actionName = "reveal-pw-type-text";
      } else {
        actionName = "noop-attr";
      }
      applyVisibilityProps(rec);
    } else if (opRoll === 7 && active.length > 0) {
      const rec = rng.pick(active);
      rec.edgeOff = rng.pick([null, "left", "right", "top", "bottom"]);
      actionName = `edge:${rec.edgeOff ?? "inside"}`;
      applyVisibilityProps(rec);
    } else if (opRoll === 8) {
      const scrollTargets = active.filter((r) => r.inScroll);
      if (scrollTargets.length > 0) {
        const scrollAway = rng.chance(0.5);
        actionName = `inner-scroll:${scrollAway ? "out" : "in"}`;
        scrollContainer.scrollTop = scrollAway ? 500 : 0;
        for (const r of scrollTargets) r.scrolledOut = scrollAway;
      } else {
        actionName = "noop-scroll";
      }
    } else {
      const nextShow = !af.exports.getExtSettings().showAutofillIcon;
      actionName = `toggleIcon=${nextShow}`;
      af.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: nextShow, showAutofillDropdown: true, showSaveBanner: true, showInlineToast: true } });
    }

    af.flushAll();
    stats.cases += 1;
    assertBadgeInvariants(step, actionName);
  }

  // Deterministic boundary probes for scroll-into-view scan & revealed data-au1-pw re-scan
  const boundaryErrors = [];
  stats.cases += 1;
  const afBoundary = createAutofillDomHarness({ innerWidth: 1200, innerHeight: 800 });
  const sc = afBoundary.makeNode("div");
  sc.setBaseRect({ left: 20, top: 20, width: 400, height: 200 });
  sc.style.overflowY = "auto";
  const scInput = afBoundary.makeNode("input");
  scInput.type = "password";
  scInput.setBaseRect({ left: 30, top: 40, width: 200, height: 32 });
  sc.appendChild(scInput);
  afBoundary.bodyEl.appendChild(sc);
  afBoundary.flushAll();
  sc.scrollTop = 400;
  afBoundary.flushAll();
  afBoundary.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: false, showAutofillDropdown: true, showSaveBanner: true, showInlineToast: true } });
  afBoundary.flushAll();
  afBoundary.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: true, showAutofillDropdown: true, showSaveBanner: true, showInlineToast: true } });
  afBoundary.flushAll();
  sc.scrollTop = 0;
  afBoundary.flushAll();
  if (!afBoundary.exports.badgeManager.has(scInput)) {
    boundaryErrors.push("scroll-out -> toggleIcon=false -> toggleIcon=true -> scroll-in left visible login input without badge (autofill.js scroll handler omits debouncedScan)");
  }

  stats.cases += 1;
  const afPw = createAutofillDomHarness({ innerWidth: 1200, innerHeight: 800 });
  const pwWrap = afPw.makeNode("div");
  const pwInput = afPw.makeNode("input");
  pwInput.type = "password";
  pwInput.setBaseRect({ left: 30, top: 40, width: 200, height: 32 });
  pwWrap.appendChild(pwInput);
  afPw.bodyEl.appendChild(pwWrap);
  afPw.flushAll();
  pwInput.type = "text";
  afPw.flushAll();
  afPw.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: false, showAutofillDropdown: true, showSaveBanner: true, showInlineToast: true } });
  afPw.flushAll();
  afPw.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: true, showAutofillDropdown: true, showSaveBanner: true, showInlineToast: true } });
  afPw.flushAll();
  if (!afPw.exports.badgeManager.has(pwInput)) {
    boundaryErrors.push("reveal-pw(type=text, data-au1-pw=true) -> toggleIcon=false -> toggleIcon=true lost badge outside <form> (isLoginOrCredentialField omits PW_ATTR)");
  }

  if (boundaryErrors.length > 0) {
    assert.fail(`[Prop3 seed=${rng.seed} step=${transitions + 1}] ${boundaryErrors.join("; ")}`);
  }
  return transitions + 2;
}

async function runProperty4(rng, stats) {
  const af = createAutofillDomHarness({ innerWidth: 800, innerHeight: 600, asyncIpc: true });
  const input = af.makeNode("input");
  input.type = "email";
  input.setBaseRect({ left: 20, top: 20, width: 220, height: 32 });
  af.bodyEl.appendChild(input);
  af.flushAll();

  const FORBIDDEN_GEN_RE = /generate\s*(password|username)|สุ่ม(รหัสผ่าน|ชื่อผู้ใช้)|au1-dd-gen-pw|au1-dd-gen-user/i;
  let currentInput = input;

  function ensureConnectedVisibleInput(vpW, vpH, moveInput = false) {
    const wasDetached = !currentInput.isConnected;
    if (wasDetached) {
      currentInput = af.makeNode("input");
      currentInput.type = "email";
      af.bodyEl.appendChild(currentInput);
    }
    if (wasDetached || moveInput) {
      const edge = rng.pick(["top-left", "top-right", "bottom-left", "bottom-right", "center"]);
      let left = 40;
      let top = 40;
      if (edge === "top-left") { left = -40; top = -5; }
      else if (edge === "top-right") { left = vpW - 60; top = 4; }
      else if (edge === "bottom-left") { left = 4; top = vpH - 20; }
      else if (edge === "bottom-right") { left = vpW - 50; top = vpH - 18; }
      else { left = rng.int(16, Math.max(16, vpW - 220)); top = rng.int(16, Math.max(16, vpH - 40)); }
      currentInput.setBaseRect({ left, top, width: 200, height: 32 });
    }
    af.flushAll();
    return af.exports.badgeManager.entries.get(currentInput)?.badge || null;
  }

  function assertDropdownInvariants(step, op) {
    const dds = af.documentMock.querySelectorAll(".au1-autofill-dropdown");
    assert.ok(dds.length <= 1, `[Prop4 seed=${rng.seed} step=${step} ${op}] expected <=1 dropdown, found ${dds.length}`);
    if (dds.length === 1) {
      const dd = dds[0];
      const allHtml = [dd.innerHTML, ...dd.querySelectorAll("*").map((c) => c.innerHTML || c.textContent || "")].join("\n");
      assert.equal(FORBIDDEN_GEN_RE.test(allHtml), false, `[Prop4 step=${step} ${op}] generator button leaked into dropdown: ${allHtml}`);

      const left = parseFloat(dd.style.left);
      const top = parseFloat(dd.style.top);
      const width = parseFloat(dd.style.width);
      const rect = dd.getBoundingClientRect();
      assert.ok(Number.isFinite(left) && Number.isFinite(top) && Number.isFinite(width), `[Prop4 step=${step}] missing dropdown coords`);
      assert.ok(left >= 0 && left + width <= af.windowMock.innerWidth, `[Prop4 step=${step}] dropdown horizontal bounds [${left}, ${left + width}] outside [0, ${af.windowMock.innerWidth}]`);
      assert.ok(top >= 0 && top + rect.height <= af.windowMock.innerHeight, `[Prop4 step=${step}] dropdown vertical bounds [${top}, ${top + rect.height}] outside [0, ${af.windowMock.innerHeight}]`);
    }
  }

  const steps = 150;
  for (let step = 1; step <= steps; step += 1) {
    const shouldResize = rng.chance(0.2);
    const vpW = shouldResize ? rng.pick([360, 480, 800, 1280]) : af.windowMock.innerWidth;
    const vpH = shouldResize ? rng.pick([260, 400, 600, 900]) : af.windowMock.innerHeight;
    if (shouldResize) {
      af.setViewport(vpW, vpH);
    }
    const noOpenDd = af.documentMock.querySelectorAll(".au1-autofill-dropdown").length === 0;
    const badge = ensureConnectedVisibleInput(vpW, vpH, noOpenDd && rng.chance(0.6));

    const roll = rng.int(0, 9);
    let op = "";
    if (roll === 0 && badge) {
      op = "untrusted-badge-click";
      const beforeDd = af.documentMock.querySelectorAll(".au1-autofill-dropdown").length;
      const beforeIpc = af.pendingIpc.length;
      badge.click({ isTrusted: false });
      assert.equal(af.pendingIpc.length, beforeIpc, `[Prop4 step=${step}] untrusted badge click must not start IPC`);
      if (beforeDd === 0) {
        assert.equal(af.documentMock.querySelectorAll(".au1-autofill-dropdown").length, 0, `[Prop4 step=${step}] untrusted badge click must never open dropdown`);
      }
    } else if (roll === 1 && af.documentMock.querySelector(".au1-autofill-dropdown")) {
      op = "untrusted-dropdown-interaction";
      const dd = af.documentMock.querySelector(".au1-autofill-dropdown");
      const unlockBtn = dd.querySelector(".au1-dd-unlock-btn");
      const beforeMsgs = af.sentMessages.length;
      if (unlockBtn) {
        unlockBtn.click({ isTrusted: false });
        assert.equal(af.sentMessages.length, beforeMsgs, `[Prop4 step=${step}] untrusted unlock CTA click must not send openUnlockPopup`);
      }
      const rows = dd.children.filter((c) => c.tagName === "DIV" && c.children.length > 0);
      if (rows.length > 0) {
        rows[0].click({ isTrusted: false });
        assert.equal(currentInput.value, "", `[Prop4 step=${step}] untrusted item row click must not fill input`);
      }
    } else if (roll <= 2 && badge) {
      op = "rapid-double-click";
      badge.click({ isTrusted: true });
      badge.click({ isTrusted: true });
    } else if (roll <= 4 && badge) {
      op = "trusted-badge-click";
      badge.click({ isTrusted: true });
    } else if (roll === 5) {
      op = "closeDropdown";
      af.exports.closeDropdown();
    } else if (roll === 6) {
      op = "detach-mid-ipc";
      currentInput.remove();
      af.flushMutations();
    } else if (roll === 7) {
      const enabled = !af.exports.getExtSettings().showAutofillDropdown;
      op = `toggleDropdownSetting=${enabled}`;
      af.chromeMock.storage.local.set({ extSettings: { showAutofillIcon: true, showAutofillDropdown: enabled, showSaveBanner: true, showInlineToast: true } });
    } else if (af.pendingIpc.length > 0) {
      op = "resolve-ipc";
      const idx = rng.int(0, af.pendingIpc.length - 1);
      const stateKind = rng.pick(["locked", "error", "empty", "matched"]);
      if (stateKind === "locked") {
        af.resolveIpcAt(idx, { success: false, locked: true, error: "Vault is locked" });
      } else if (stateKind === "error") {
        af.resolveIpcAt(idx, undefined, { message: "Connection failed" });
      } else if (stateKind === "empty") {
        af.resolveIpcAt(idx, { success: true, matched: [] });
      } else {
        af.resolveIpcAt(idx, {
          success: true,
          matched: [
            { id: "m1", title: "Alpha", username: "a@example.com", totp: "JBSWY3DPEHPK3PXP" },
            { id: "m2", title: "Beta", username: "b@example.com" }
          ]
        });
      }
    } else if (badge) {
      op = "click-and-resolve";
      badge.click({ isTrusted: true });
      if (af.pendingIpc.length > 0) {
        af.resolveIpcAt(0, { success: true, matched: [{ id: "m1", title: "Site", username: "u" }] });
      }
    }

    // Drain any remaining stale IPCs occasionally to keep queue bounded and test late arrival safety
    if (af.pendingIpc.length > 3) {
      const idx = rng.int(0, af.pendingIpc.length - 1);
      af.resolveIpcAt(idx, { success: true, matched: [{ id: "late", title: "Late", username: "late" }] });
    }

    stats.cases += 1;
    assertDropdownInvariants(step, op);
  }

  // Drain all remaining in-flight IPCs and verify invariant holds
  while (af.pendingIpc.length > 0) {
    af.resolveIpcAt(0, { success: true, matched: [{ id: "drain", title: "Drain", username: "d" }] });
    assertDropdownInvariants(steps + 1, "drain");
  }
  return steps;
}

async function runProperty5(rng, stats) {
  const masterPw = "StateMachineMaster!2026";
  const initialItems = [
    { id: "p5_1", title: "Bank", url: "https://bank.example", username: "alice", password: "SecretBank!1" },
    { id: "p5_2", title: "Mail", url: "https://mail.example", username: "alice@mail.example", password: "SecretMail!2" }
  ];
  const srv = await createMockZkServer({ username: "alice", password: masterPw, iterations: 100000, initialItems });
  const bg = createBackgroundHarness();
  bg.setFetch(srv.handler);

  // Reference state model
  const model = {
    unlocked: false,
    autoLockEnabled: true,
    autoLockMins: 15,
    lockMode: "master",
    pinConfigured: false,
    pinUnlockAvailable: false,
    activePin: null,
    pinAttempts: 0
  };

  async function assertStateInvariants(step, actionDesc) {
    const status = (await bg.sendMessage({ action: "getStatus" })).resp;
    assert.equal(status.success, true, `[Prop5 step=${step} ${actionDesc}] getStatus failed`);
    assert.equal(status.data.unlocked, model.unlocked, `[Prop5 step=${step} ${actionDesc}] unlocked mismatch`);
    assert.equal(status.pinConfigured, model.pinConfigured, `[Prop5 step=${step} ${actionDesc}] pinConfigured mismatch`);
    assert.equal(status.pinUnlockAvailable, model.pinUnlockAvailable, `[Prop5 step=${step} ${actionDesc}] pinUnlockAvailable mismatch`);

    const itemsRes = (await bg.sendMessage({ action: "getItems" })).resp;
    if (model.unlocked) {
      assert.equal(itemsRes.success, true, `[Prop5 step=${step} ${actionDesc}] unlocked getItems failed`);
      assert.deepEqual(itemsRes.items, initialItems, `[Prop5 step=${step} ${actionDesc}] decrypted items mismatch`);
      assert.ok(bg.sessionStore.vaultKeyB64, `[Prop5 step=${step} ${actionDesc}] vaultKeyB64 missing while unlocked`);
    } else {
      assert.equal(itemsRes.success, false, `[Prop5 step=${step} ${actionDesc}] locked getItems must fail`);
      assert.match(itemsRes.error || "", /locked/i);
      assert.equal(bg.sessionStore.vaultKeyB64, undefined, `[Prop5 step=${step} ${actionDesc}] vaultKeyB64 must be cleared on lock`);
    }
    if (!model.pinConfigured) {
      assert.equal(bg.sessionStore.pinWrappedKey, undefined, `[Prop5 step=${step} ${actionDesc}] pinWrappedKey must be wiped`);
      assert.equal(status.pinUnlockAvailable, false);
    }
  }

  // Start by unlocking once
  const initUl = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
  assert.equal(initUl.success, true);
  model.unlocked = true;
  await assertStateInvariants(0, "initial-unlock");

  const steps = 65;
  for (let step = 1; step <= steps; step += 1) {
    const roll = rng.int(0, 9);
    let desc = "";

    if (roll <= 1) {
      // Unlock with master password
      desc = "unlock-master";
      const res = (await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw })).resp;
      assert.equal(res.success, true, `[Prop5 step=${step}] master unlock failed: ${res.error}`);
      model.unlocked = true;
      model.pinConfigured = false;
      model.pinUnlockAvailable = false;
      model.activePin = null;
      model.pinAttempts = 0;
    } else if (roll === 2) {
      // updateExtSettings: valid 1..1440m and invalid values
      if (rng.chance(0.65)) {
        const mins = rng.pick([1, 5, 15, 60, 1440, rng.int(1, 1440)]);
        const autoEnabled = rng.chance(0.8);
        const lockMode = rng.chance(0.5) ? "pin" : "master";
        desc = `updateExtSettings-valid(mins=${mins},en=${autoEnabled},mode=${lockMode})`;
        const res = (await bg.sendMessage({ action: "updateExtSettings", settings: { autoLockMins: mins, autoLockEnabled: autoEnabled, lockMode } })).resp;
        if (lockMode === "pin" && !model.pinConfigured) {
          assert.equal(res.success, false);
          assert.equal(res.error, "pin_not_configured");
        } else {
          assert.equal(res.success, true, `[Prop5 step=${step}] valid updateExtSettings failed: ${res.error}`);
          model.autoLockMins = mins;
          model.autoLockEnabled = autoEnabled;
          model.lockMode = lockMode;
          assert.equal(res.settings.autoLockMins, mins);
          assert.equal(res.settings.autoLockEnabled, autoEnabled);
          assert.equal(res.settings.lockMode, lockMode);
        }
      } else {
        const badPatch = rng.pick([
          { autoLockMins: 0 },
          { autoLockMins: -5 },
          { autoLockMins: 1441 },
          { autoLockMins: 12.5 },
          { autoLockMins: "15" },
          { autoLockEnabled: "true" },
          { lockMode: "faceid" }
        ]);
        desc = `updateExtSettings-invalid(${JSON.stringify(badPatch)})`;
        const res = (await bg.sendMessage({ action: "updateExtSettings", settings: badPatch })).resp;
        assert.equal(res.success, false, `[Prop5 step=${step}] invalid settings must be rejected`);
      }
    } else if (roll === 3) {
      // setPinLock (valid 4-8 digits & invalid formats)
      if (rng.chance(0.65)) {
        const len = rng.int(4, 8);
        const pin = rng.str(len, "0123456789");
        desc = `setPinLock-valid(len=${len})`;
        const res = (await bg.sendMessage({ action: "setPinLock", pin })).resp;
        if (!model.unlocked) {
          assert.equal(res.success, false);
        } else {
          assert.equal(res.success, true, `[Prop5 step=${step}] valid setPinLock failed: ${res.error}`);
          model.pinConfigured = true;
          model.lockMode = "pin";
          model.activePin = pin;
          model.pinAttempts = 0;
          model.pinUnlockAvailable = false;
        }
      } else {
        const badPin = rng.pick(["123", "123456789", "abcd", "12a4", "", 1234]);
        desc = `setPinLock-invalid(${JSON.stringify(badPin)})`;
        const res = (await bg.sendMessage({ action: "setPinLock", pin: badPin })).resp;
        assert.equal(res.success, false);
      }
    } else if (roll <= 5) {
      // performLock across all 4 reasons
      const reason = rng.pick(["locked", "auto_locked", "server_switched", "session_expired"]);
      desc = `performLock(${reason})`;
      if (reason === "locked") {
        const res = (await bg.sendMessage({ action: "lock" })).resp;
        assert.equal(res.success, true);
      } else if (reason === "auto_locked") {
        await bg.triggerAlarm("au1_auto_lock");
      } else if (reason === "server_switched") {
        const srvUrl = rng.pick(["https://vault.example.com", "http://127.0.0.1:8765"]);
        const res = (await bg.sendMessage({ action: "setServerUrl", serverUrl: srvUrl })).resp;
        assert.equal(res.success, true);
      } else {
        await bg.sandbox.performLock({ reason: "session_expired", notifyServer: false });
      }
      model.unlocked = false;
      const canKeepPin = (reason === "locked" || reason === "auto_locked") && model.lockMode === "pin" && model.pinConfigured;
      if (!canKeepPin) {
        model.pinConfigured = false;
        model.pinUnlockAvailable = false;
        model.activePin = null;
        model.pinAttempts = 0;
      } else {
        model.pinUnlockAvailable = true;
      }
    } else if (roll <= 7) {
      // unlockWithPin: correct or wrong (up to 5-attempt lockout)
      const tryCorrect = rng.chance(0.4) && model.activePin !== null;
      const guessPin = tryCorrect ? model.activePin : (model.activePin === "9999" ? "1111" : "9999");
      desc = `unlockWithPin(${tryCorrect ? "correct" : "wrong"})`;
      const res = (await bg.sendMessage({ action: "unlockWithPin", pin: guessPin })).resp;
      if (!model.pinConfigured) {
        assert.equal(res.success, false);
        assert.equal(res.error, "pin_not_available");
      } else if (tryCorrect) {
        assert.equal(res.success, true, `[Prop5 step=${step}] valid PIN failed when pinConfigured=true: ${res.error}`);
        model.unlocked = true;
        model.pinUnlockAvailable = false;
        model.pinAttempts = 0;
      } else {
        assert.equal(res.success, false);
        model.pinAttempts += 1;
        if (model.pinAttempts >= 5) {
          assert.equal(res.error, "pin_locked_out");
          assert.equal(res.remainingAttempts, 0);
          model.unlocked = false;
          model.pinConfigured = false;
          model.pinUnlockAvailable = false;
          model.activePin = null;
          model.pinAttempts = 0;
        } else {
          assert.equal(res.error, "invalid_pin");
          assert.equal(res.remainingAttempts, 5 - model.pinAttempts);
        }
      }
    } else if (roll === 8) {
      desc = "clearPinLock";
      const res = (await bg.sendMessage({ action: "clearPinLock" })).resp;
      assert.equal(res.success, true);
      model.pinConfigured = false;
      model.pinUnlockAvailable = false;
      model.lockMode = "master";
      model.activePin = null;
      model.pinAttempts = 0;
    } else {
      // Time-advance auto-lock expiration check
      const deltaMs = model.autoLockEnabled
        ? (rng.chance(0.5) ? model.autoLockMins * 60_000 + 1000 : Math.max(1000, Math.floor(model.autoLockMins * 30_000)))
        : 3600 * 60_000;
      bg.advanceTime(deltaMs);
      desc = `advanceTime(${deltaMs}ms)`;
      if (model.unlocked && model.autoLockEnabled && deltaMs >= model.autoLockMins * 60_000) {
        // Deadline expired: next getItems auto-locks cleanly
        const expiredProbe = (await bg.sendMessage({ action: "getItems" })).resp;
        assert.equal(expiredProbe.success, false);
        model.unlocked = false;
        if (model.lockMode === "pin" && model.pinConfigured) {
          model.pinUnlockAvailable = true;
        } else {
          model.pinConfigured = false;
          model.pinUnlockAvailable = false;
          model.activePin = null;
          model.pinAttempts = 0;
        }
      }
    }

    stats.cases += 1;
    await assertStateInvariants(step, desc);
  }

  // Deterministic 5-attempt lockout verification even if RNG didn't hit 5 consecutive misses
  stats.cases += 1;
  await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw });
  await bg.sendMessage({ action: "setPinLock", pin: "2468" });
  await bg.sendMessage({ action: "lock" });
  for (let a = 1; a <= 4; a += 1) {
    const miss = (await bg.sendMessage({ action: "unlockWithPin", pin: "0000" })).resp;
    assert.equal(miss.success, false);
    assert.equal(miss.error, "invalid_pin");
    assert.equal(miss.remainingAttempts, 5 - a);
    assert.ok(bg.sessionStore.pinWrappedKey, "pinWrappedKey stays before 5th failed attempt");
  }
  const fifth = (await bg.sendMessage({ action: "unlockWithPin", pin: "0000" })).resp;
  assert.equal(fifth.success, false);
  assert.equal(fifth.error, "pin_locked_out");
  assert.equal(bg.sessionStore.pinWrappedKey, undefined);
  assert.equal((await bg.sendMessage({ action: "getStatus" })).resp.pinUnlockAvailable, false);
  assert.equal((await bg.sendMessage({ action: "unlockWithPin", pin: "2468" })).resp.success, false);

  // Verify popup handleLockVault + background lock response contract when Quick PIN is enabled
  stats.cases += 1;
  const pop = createPopupHarness();
  pop.setSendMessageResponder((msg, cb) => {
    bg.sendMessage(msg).then(({ resp }) => cb(resp)).catch((err) => cb({ success: false, error: err.message }));
  });
  await bg.sendMessage({ action: "unlock", username: "alice", password: masterPw });
  await bg.sendMessage({ action: "setPinLock", pin: "2468" });
  pop.sandbox.loadVaultData();
  await new Promise((r) => setTimeout(r, 25));
  pop.sandbox.handleLockVault();
  await new Promise((r) => setTimeout(r, 25));
  const pinBoxDisplay = pop.getEl("pinUnlockBox").style.display;
  assert.equal(
    pinBoxDisplay,
    "block",
    `[Prop5 seed=${rng.seed} step=${steps + 2} popup-handleLockVault] Quick PIN lock must return pinUnlockAvailable so #pinUnlockBox shows immediately (got display=${pinBoxDisplay}, status.pinUnlockAvailable=${(await bg.sendMessage({ action: "getStatus" })).resp.pinUnlockAvailable})`
  );

  return steps + 2;
}

async function runProperty6(rng, stats) {
  const bg = createBackgroundHarness();
  const merge = bg.sandbox.mergeVaultsLWW;

  function randomVault(baseIds, baseTs) {
    const items = [];
    for (const id of baseIds) {
      if (rng.chance(0.2)) continue; // omitted
      const updated = baseTs + rng.int(-50, 200);
      const trashed = rng.chance(0.2);
      const item = {
        id,
        title: `Title_${id}_${rng.str(4)}`,
        url: `https://${id}.example.com`,
        username: `user_${rng.str(3)}`,
        password: `pw_${rng.str(6)}`,
        updated_at: updated,
        customItemField: rng.str(5)
      };
      if (trashed) {
        item.trashed = true;
        item.trashed_at = updated + rng.int(0, 30);
      }
      items.push(item);
    }
    const allFolders = ["Personal", "Work", "Finance", "Social", `Custom_${rng.str(3)}`];
    const folders = allFolders.filter(() => rng.chance(0.55));
    return {
      version: 1,
      items,
      folders,
      created_at: 1700000000,
      updated_at: baseTs + rng.int(0, 200),
      [`unknownTop_${rng.pick(["a", "b"])}`]: rng.str(6)
    };
  }

  const propCases = 120;
  for (let i = 0; i < propCases; i += 1) {
    stats.cases += 1;
    const idPool = Array.from({ length: rng.int(3, 8) }, (_, idx) => `id_${idx}`);
    const base = randomVault(idPool, 1000);
    const local = randomVault(idPool, 1020);
    const remote = randomVault(idPool, 1040);

    // 1. Determinism
    const m1 = merge(local, remote);
    const m2 = merge(local, remote);
    assert.deepEqual(m1, m2, `[Prop6 seed=${rng.seed} case=${i}] mergeVaultsLWW must be deterministic`);

    // 2. Idempotency: merge(merge(a, b), b) === merge(a, b)
    const mIdem = merge(m1, remote);
    assert.deepEqual(mIdem, m1, `[Prop6 seed=${rng.seed} case=${i}] mergeVaultsLWW must be idempotent`);

    // 3. Unknown top-level fields & folder union preservation
    for (const k of Object.keys(local)) {
      if (k.startsWith("unknownTop_") && !(k in remote)) {
        assert.equal(m1[k], local[k], `[Prop6 case=${i}] missing local unknown field ${k}`);
      }
    }
    for (const k of Object.keys(remote)) {
      if (k.startsWith("unknownTop_")) {
        assert.equal(m1[k], remote[k], `[Prop6 case=${i}] missing remote unknown field ${k}`);
      }
    }
    const expectedFolderSet = new Set([...(remote.folders || []), ...(local.folders || [])]);
    assert.deepEqual(new Set(m1.folders || []), expectedFolderSet, `[Prop6 case=${i}] folder union mismatch`);

    // 4. Newer timestamp wins + item unknown field preserved
    const localById = new Map(local.items.map((it) => [it.id, it]));
    const remoteById = new Map(remote.items.map((it) => [it.id, it]));
    const mergedById = new Map(m1.items.map((it) => [it.id, it]));
    for (const id of new Set([...localById.keys(), ...remoteById.keys()])) {
      const l = localById.get(id);
      const r = remoteById.get(id);
      const win = mergedById.get(id);
      assert.ok(win, `[Prop6 case=${i}] missing merged item ${id}`);
      if (l && r) {
        const lTs = Math.max(Number(l.updated_at) || 0, Number(l.trashed_at) || 0);
        const rTs = Math.max(Number(r.updated_at) || 0, Number(r.trashed_at) || 0);
        const expectedWinner = lTs > rTs ? l : r;
        assert.deepEqual(win, expectedWinner, `[Prop6 case=${i}] LWW winner mismatch for ${id}`);
      } else {
        assert.deepEqual(win, l || r);
      }
    }

    // 5. Three-way base/local/remote associativity check on LWW items
    const baseMerged = merge(base, remote);
    const localMerged = merge(local, baseMerged);
    const idsInUnion = new Set([
      ...base.items.map((x) => x.id),
      ...local.items.map((x) => x.id),
      ...remote.items.map((x) => x.id)
    ]);
    assert.equal(localMerged.items.length, idsInUnion.size);
  }

  // Also test 15 real encrypted 409 conflict cycles through background.js saveItem/deleteItem
  const e2eCases = 15;
  for (let i = 0; i < e2eCases; i += 1) {
    stats.cases += 1;
    const pw = "ConflictPropMaster!2026";
    const srv = await createMockZkServer({
      username: "alice",
      password: pw,
      initialItems: [
        { id: "shared_1", title: "BaseTitle", url: "https://s.example", username: "u", password: "p", updated_at: 100, tag: "base" }
      ],
      folders: ["Personal", "Work"]
    });
    const bgConflict = createBackgroundHarness();
    bgConflict.setFetch(srv.handler);
    assert.equal((await bgConflict.sendMessage({ action: "unlock", username: "alice", password: pw })).resp.success, true);

    const remoteWin = rng.chance(0.5);
    const remoteTs = remoteWin ? 9999999999 : 50;
    const remoteEnv = await Au1Crypto.encryptVaultEnvelope({
      version: 1,
      items: [
        { id: "shared_1", title: "RemoteTitle", url: "https://s.example", username: "u", password: "p", updated_at: remoteTs, tag: "remote", extra: 42 },
        { id: `rem_${i}`, title: "RemoteOnly", url: "https://rem.example", username: "r", password: "rp", updated_at: 500 }
      ],
      folders: ["Personal", "Finance"],
      created_at: 1700000000,
      customRoot: `root_${i}`,
      updated_at: 500
    }, srv.vaultKey, srv.kdf);
    srv.setCurrentEnvelope(remoteEnv, `etag_rem_${i}`);

    const useDelete = i % 3 === 2;
    if (useDelete) {
      const permanent = i % 6 === 5;
      const delRes = (await bgConflict.sendMessage({
        action: "deleteItem",
        id: "shared_1",
        permanent
      })).resp;
      assert.equal(delRes.success, true);
      const dec = await Au1Crypto.decryptVaultEnvelope(srv.getCurrentEnvelope(), pw);
      assert.equal(dec.vault.customRoot, `root_${i}`);
      assert.deepEqual(new Set(dec.vault.folders), new Set(["Personal", "Finance", "Work"]));
      const shared = dec.vault.items.find((it) => it.id === "shared_1");
      if (permanent) assert.equal(shared, undefined);
      else assert.equal(shared.trashed, true);
    } else {
      const saveRes = (await bgConflict.sendMessage({
        action: "saveItem",
        item: { id: `loc_${i}`, title: "LocalOnly", url: "https://loc.example", username: "l", password: "lp" }
      })).resp;
      assert.equal(saveRes.success, true);

      const dec = await Au1Crypto.decryptVaultEnvelope(srv.getCurrentEnvelope(), pw);
      assert.equal(dec.vault.customRoot, `root_${i}`);
      assert.deepEqual(new Set(dec.vault.folders), new Set(["Personal", "Finance", "Work"]));
      const shared = dec.vault.items.find((it) => it.id === "shared_1");
      assert.equal(shared.title, remoteWin ? "RemoteTitle" : "BaseTitle");
    }
  }

  return propCases + e2eCases;
}

async function runProperty7(rng, stats) {
  const bg = createBackgroundHarness();
  const origins = [
    "https://alpha.example",
    "https://beta.example",
    "https://sub.alpha.example",
    "http://localhost:3000"
  ];
  const tabForOrigin = new Map(origins.map((o, idx) => [o, 200 + idx]));
  const expectedPending = new Map(); // tabId -> { origin, username, password, expiresAt }
  const expectedNever = new Set();

  function senderFor(origin, tabId) {
    const u = new URL(origin);
    return {
      id: bg.chromeMock.runtime.id,
      url: `${origin}/login`,
      tab: { id: tabId, windowId: 1, url: `${origin}/login` },
      _host: u.hostname.toLowerCase()
    };
  }

  function assertZeroLeaks(step, desc) {
    const localSerialized = JSON.stringify(bg.localStore);
    for (const p of expectedPending.values()) {
      assert.equal(localSerialized.includes(p.password), false, `[Prop7 step=${step} ${desc}] password leaked into localStore`);
    }
  }

  const steps = 120;
  for (let step = 1; step <= steps; step += 1) {
    const origin = rng.pick(origins);
    const tabId = tabForOrigin.get(origin);
    const sender = senderFor(origin, tabId);
    const roll = rng.int(0, 8);
    let desc = "";

    if (roll <= 1) {
      const user = `u_${rng.str(4)}`;
      const pass = `Pass_${rng.str(10)}!`;
      desc = `capture(${origin})`;
      const res = (await bg.sendMessage({
        action: "captureLoginCandidate",
        creds: { host: sender._host, username: user, password: pass }
      }, sender)).resp;
      if (expectedNever.has(origin)) {
        assert.equal(res.captured, false, `[Prop7 step=${step}] neverSaveOrigin must suppress capture`);
        assert.equal(res.ignored, true);
        expectedPending.delete(tabId);
      } else {
        assert.equal(res.success, true);
        assert.equal(res.captured, true);
        // Deduplicated per tab/origin: only latest candidate exists for tabId
        expectedPending.set(tabId, { origin, username: user, password: pass, expiresAt: bg.getNow() + 60_000 });
        const rawMap = bg.sessionStore.pendingLoginSaves || {};
        const matchingForTab = Object.values(rawMap).filter((e) => e.tabId === tabId);
        assert.equal(matchingForTab.length, 1, `[Prop7 step=${step}] pending candidate must deduplicate per tab/origin`);
      }
    } else if (roll === 2) {
      // Cross-origin probe: query tabId with a DIFFERENT origin
      const otherOrigin = rng.pick(origins.filter((o) => o !== origin));
      const crossSender = senderFor(otherOrigin, tabId);
      desc = `cross-origin-query(${otherOrigin} on tab ${tabId})`;
      const res = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, crossSender)).resp;
      assert.equal(res.eligible, false, `[Prop7 step=${step}] cross-origin query must never see another origin's pending save`);
      assert.equal(res.password, undefined);
    } else if (roll === 3) {
      desc = `getPendingLoginSave(${origin})`;
      const res = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, sender)).resp;
      const expected = expectedPending.get(tabId);
      const valid = Boolean(expected && expected.origin === origin && bg.getNow() < expected.expiresAt && !expectedNever.has(origin));
      assert.equal(res.eligible, valid, `[Prop7 step=${step}] getPendingLoginSave eligible mismatch`);
      assert.equal(res.password, undefined, `[Prop7 step=${step}] getPendingLoginSave must NEVER return password`);
      if (valid) {
        assert.equal(res.username, expected.username);
        assert.equal(JSON.stringify(res).includes(expected.password), false, `[Prop7 step=${step}] password leaked in metadata`);
      }
    } else if (roll === 4) {
      desc = `pending_2fa(${origin})`;
      const res = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "pending_2fa" }, sender)).resp;
      const expected = expectedPending.get(tabId);
      const valid = Boolean(expected && expected.origin === origin && bg.getNow() < expected.expiresAt && !expectedNever.has(origin));
      assert.equal(res.eligible, false);
      if (valid) assert.equal(res.pending_2fa, true);
    } else if (roll === 5) {
      desc = `commit-while-locked(${origin})`;
      const res = (await bg.sendMessage({ action: "commitPendingLoginSave" }, sender)).resp;
      const expected = expectedPending.get(tabId);
      const valid = Boolean(expected && expected.origin === origin && bg.getNow() < expected.expiresAt);
      assert.equal(res.success, false);
      if (valid) assert.equal(res.locked, true);
      else assert.equal(res.expired, true);
    } else if (roll === 6) {
      const never = rng.chance(0.5);
      desc = `dismiss(never=${never}, ${origin})`;
      const res = (await bg.sendMessage({ action: "dismissPendingLoginSave", neverForSite: never }, sender)).resp;
      assert.equal(res.success, true);
      expectedPending.delete(tabId);
      if (never) expectedNever.add(origin);
    } else if (roll === 7) {
      if (expectedNever.size > 0 && rng.chance(0.6)) {
        const target = rng.pick(Array.from(expectedNever));
        desc = `removeNeverSave(${target})`;
        const res = (await bg.sendMessage({ action: "removeNeverSaveOrigin", origin: target })).resp;
        assert.equal(res.success, true);
        expectedNever.delete(target);
      } else {
        desc = "clearNeverSaveOrigins";
        const res = (await bg.sendMessage({ action: "clearNeverSaveOrigins" })).resp;
        assert.equal(res.success, true);
        expectedNever.clear();
      }
    } else {
      // Advance clock past 60s TTL to test expiry pruning
      const delta = rng.chance(0.5) ? 61_000 : 10_000;
      desc = `advanceTime(${delta}ms)`;
      bg.advanceTime(delta);
      for (const [k, v] of Array.from(expectedPending.entries())) {
        if (bg.getNow() >= v.expiresAt) expectedPending.delete(k);
      }
      const res = (await bg.sendMessage({ action: "getPendingLoginSave", outcome: "succeeded" }, sender)).resp;
      const expected = expectedPending.get(tabId);
      const valid = Boolean(expected && expected.origin === origin && !expectedNever.has(origin));
      assert.equal(res.eligible, valid, `[Prop7 step=${step}] expired entry returned`);
    }

    stats.cases += 1;
    assertZeroLeaks(step, desc);
  }
  return steps;
}

async function runProperty8(rng, stats) {
  const af = createAutofillDomHarness({ hostname: "safe.example" });
  const pop = createPopupHarness();
  const afDict = af.exports.AU1_AF_I18N;
  const extDict = vm.runInContext("EXT_I18N", pop.sandbox);

  // 1. 100% EN/TH key & placeholder parity in both AU1_AF_I18N and EXT_I18N
  let keyChecks = 0;
  for (const [name, dict] of [["AU1_AF_I18N", afDict], ["EXT_I18N", extDict]]) {
    const enKeys = Object.keys(dict.en).sort();
    const thKeys = Object.keys(dict.th).sort();
    assert.deepEqual(enKeys, thKeys, `${name} en/th keys must match 100%`);
    for (const k of enKeys) {
      stats.cases += 1;
      keyChecks += 1;
      assert.ok(typeof dict.en[k] === "string" && dict.en[k].length > 0, `${name}.en.${k} empty`);
      assert.ok(typeof dict.th[k] === "string" && dict.th[k].length > 0, `${name}.th.${k} empty`);
      const enVars = (dict.en[k].match(/\{[a-zA-Z0-9_]+\}/g) || []).sort();
      const thVars = (dict.th[k].match(/\{[a-zA-Z0-9_]+\}/g) || []).sort();
      assert.deepEqual(enVars, thVars, `${name}.${k} placeholder mismatch`);
    }
  }

  // 2. Fuzz 60+ hostile host strings across EN/TH and locked/empty/matched dropdown states
  const hostilePayloads = [
    '<img src=x onerror=alert(1)>',
    '"\'><script>alert(1)</script>',
    '"><svg onload=alert(1)>',
    'evil"><iframe src="javascript:alert(1)">',
    "host' onmouseover='alert(1)",
    '<details open ontoggle=alert(1)>',
    '&"><body onload=alert(1)>',
    '<<script>script>alert(1)<</script>/script>',
    'a"b<c>d&e\'f',
    '<math><mtext></mtext><mglyph><svg onload=alert(1)>'
  ];

  const ALLOWED_STATIC_TAGS = new Set(["div", "span", "svg", "path", "button"]);
  function assertNoInjectedHtml(html, contextLabel) {
    // Extract every HTML tag opening/closing from rendered markup and verify zero injected tags or event handlers
    const tags = html.match(/<\/?[a-zA-Z][a-zA-Z0-9-]*(?:\s+[^>]*)?>/g) || [];
    for (const tag of tags) {
      const nameMatch = tag.match(/^<\/?([a-zA-Z][a-zA-Z0-9-]*)/);
      const tagName = nameMatch ? nameMatch[1].toLowerCase() : "";
      assert.equal(ALLOWED_STATIC_TAGS.has(tagName), true, `[Prop8 ${contextLabel}] unexpected HTML tag injected: ${tag}`);
      assert.equal(/\son[a-z]+\s*=/i.test(tag), false, `[Prop8 ${contextLabel}] event handler attribute injected: ${tag}`);
    }
  }

  const fuzzCount = 60;
  for (let i = 0; i < fuzzCount; i += 1) {
    stats.cases += 1;
    const base = hostilePayloads[i % hostilePayloads.length];
    const hostileHost = i < hostilePayloads.length
      ? `${base}.example`
      : `${rng.str(3)}${base}${rng.pick([".com", ".th", "\"'><img>"])}`;
    const lang = rng.pick(["en", "th"]);
    const state = rng.pick(["locked", "empty", "matched", "error"]);

    const afHost = createAutofillDomHarness({ hostname: hostileHost, origin: "https://shop.example", href: "https://shop.example/login" });
    afHost.chromeMock.storage.local.set({ extLang: lang });
    if (state === "locked") {
      afHost.setSendMessageResponder((_m, cb) => cb({ success: false, locked: true, error: "Vault is locked" }));
    } else if (state === "error") {
      afHost.setRuntimeLastError({ message: hostileHost });
      afHost.setSendMessageResponder((_m, cb) => cb(undefined));
    } else if (state === "empty") {
      afHost.setSendMessageResponder((_m, cb) => cb({ success: true, matched: [] }));
    } else {
      afHost.setSendMessageResponder((_m, cb) => cb({
        success: true,
        matched: [{ id: `id_${i}`, title: hostileHost, username: `u_${base}` }]
      }));
    }

    const inp = afHost.makeNode("input");
    inp.type = "email";
    afHost.bodyEl.appendChild(inp);
    afHost.flushAll();
    const badge = afHost.exports.badgeManager.entries.get(inp)?.badge;
    assert.ok(badge, `[Prop8 case=${i}] expected badge`);
    badge.click({ isTrusted: true });

    const dd = afHost.documentMock.querySelector(".au1-autofill-dropdown");
    assert.ok(dd, `[Prop8 case=${i}] expected dropdown`);
    const combinedHtml = [dd.innerHTML, ...dd.querySelectorAll("*").map((el) => el.innerHTML || "")].join("\n");
    assertNoInjectedHtml(combinedHtml, `seed=${rng.seed} case=${i} lang=${lang} state=${state}`);
  }

  return keyChecks + fuzzCount;
}

async function main() {
  const rng = createPrng(MASTER_SEED);
  const suiteStart = Date.now();
  console.log(`\n=== Au1Password Extension Property-Based Suite (seed=0x${rng.seed.toString(16)}) ===`);

  const properties = [
    ["Property 1: Server URL Boundary (c1480e7, 024025f)", runProperty1],
    ["Property 2: Host-Scoping Isolation (f9b4dbd)", runProperty2],
    ["Property 3: Floating Icon BadgeManager State Machine", runProperty3],
    ["Property 4: Dropdown Concurrency, Generator Removal & Viewport Bounds", runProperty4],
    ["Property 5: Auto-Lock, Quick PIN & Lock Cleanup State Machine", runProperty5],
    ["Property 6: 409 Conflict Deterministic LWW Merge (f68fe30)", runProperty6],
    ["Property 7: Pending Login Saves Isolation & Zero-Secret Leak", runProperty7],
    ["Property 8: TH/EN i18n Parity & Hostile Host Escaping", runProperty8]
  ];

  let passed = 0;
  let failed = 0;
  let totalCases = 0;

  for (const [label, fn] of properties) {
    const t0 = Date.now();
    const stats = { cases: 0 };
    try {
      await fn(rng, stats);
      totalCases += stats.cases;
      passed += 1;
      console.log(`  \x1b[32m✔ PASS\x1b[0m: ${label} [${stats.cases} cases, ${Date.now() - t0}ms]`);
    } catch (err) {
      totalCases += stats.cases;
      failed += 1;
      console.log(`  \x1b[31m✖ FAIL\x1b[0m: ${label} [seed=0x${rng.seed.toString(16)}, ${stats.cases} cases, ${Date.now() - t0}ms]`);
      console.log(`    \x1b[33mError\x1b[0m: ${err?.stack || err?.message || err}`);
    }
  }

  const totalMs = Date.now() - suiteStart;
  console.log(`\nExtension Property Summary: ${passed} passed, ${failed} failed | ${totalCases} total cases | ${totalMs}ms\n`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
