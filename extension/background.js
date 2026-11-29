// Au1Password Chrome Extension - Zero-Knowledge MV3 Background Service Worker
if (typeof Au1Crypto === "undefined" && typeof importScripts === "function") {
  importScripts("scripts/crypto.js");
}

const DEFAULT_SERVER_URL = "https://au1password.onrender.com";
const AUTO_LOCK_ALARM_NAME = "au1_auto_lock";
const DEFAULT_AUTO_LOCK_MINS = 15;
const ALLOWED_AUTO_LOCK_MINS = new Set([0, 5, 15, 30, 60]);
const USERNAME_PATTERN = /^[a-zA-Z0-9_.-]{3,32}$/;
const MAX_CONFLICT_RETRIES = 2;
const POPUP_ONLY_ACTIONS = new Set([
  "lock",
  "register",
  "unlock",
  "verify2faAndDecrypt",
  "getItems",
  "deleteItem",
  "setServerUrl",
  "setAutoLockMins",
  "getSyncStatus",
  "syncPush",
  "syncPull",
  "autofill"
]);

const SESSION_SECRET_KEYS = [
  "vaultKeyB64",
  "encryptedEnvelope",
  "vaultEtag",
  "vaultSessionToken",
  "autoLockDeadline",
  "lastUsername",
  "lockState",
  "lastLockReason"
];

// Ephemeral RAM state (wiped on MV3 SW suspension; re-hydrated from chrome.storage.session)
let extensionSessionToken = null;
let inMemoryVault = null;
let inMemoryKey = null;
let inMemoryEnvelope = null;
let inMemoryEtag = null;
let inMemoryAutoLockDeadline = null;
let inMemoryUsername = "";
let unlockInFlight = false;

// Enforce TRUSTED_CONTEXTS so content scripts can never read chrome.storage.session
function enforceSessionAccessLevel() {
  try {
    const res = chrome.storage?.session?.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
    if (res && typeof res.catch === "function") {
      res.catch(() => {});
    }
  } catch (e) {
    // Ignore in environments without setAccessLevel
  }
}

enforceSessionAccessLevel();

function setLockBadge(locked) {
  try {
    chrome.action?.setBadgeText?.({ text: locked ? "Locked" : "" });
  } catch (e) {
    // Ignore in restricted contexts
  }
}

async function sessionGet(keys) {
  if (!chrome.storage?.session) return {};
  try {
    return (await chrome.storage.session.get(keys)) || {};
  } catch (e) {
    return {};
  }
}

async function sessionSet(values) {
  if (!chrome.storage?.session) return;
  try {
    await chrome.storage.session.set(values);
  } catch (e) {
    // Ignore storage errors in restricted contexts
  }
}

async function sessionRemove(keys) {
  if (!chrome.storage?.session) return;
  try {
    await chrome.storage.session.remove(keys);
  } catch (e) {
    // Ignore storage errors in restricted contexts
  }
}

async function getServerUrl() {
  try {
    if (chrome.storage?.local) {
      const data = await chrome.storage.local.get("serverUrl");
      if (data && data.serverUrl && data.serverUrl.trim()) {
        return data.serverUrl.trim().replace(/\/+$/, "");
      }
    }
  } catch (e) {
    // Ignore storage errors in restricted contexts
  }
  return DEFAULT_SERVER_URL;
}

async function getAutoLockMins() {
  try {
    if (chrome.storage?.local) {
      const data = await chrome.storage.local.get("autoLockMins");
      const val = Number(data?.autoLockMins);
      if (Number.isInteger(val) && ALLOWED_AUTO_LOCK_MINS.has(val)) {
        return val;
      }
    }
  } catch (e) {
    // Ignore storage errors
  }
  return DEFAULT_AUTO_LOCK_MINS;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (err) {
    if (err.name === "AbortError") {
      throw new Error("Connection timed out (server may be waking up, please retry)");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function readJsonSafe(res) {
  try {
    return await res.json();
  } catch (e) {
    return {};
  }
}

async function getSessionToken() {
  if (extensionSessionToken) return extensionSessionToken;
  const data = await sessionGet("vaultSessionToken");
  if (data && data.vaultSessionToken) {
    extensionSessionToken = data.vaultSessionToken;
  }
  return extensionSessionToken;
}

async function getAuthHeaders(extra = {}) {
  const h = { ...extra };
  const token = await getSessionToken();
  if (token) {
    h["Authorization"] = `Bearer ${token}`;
    h["X-Vault-Token"] = token;
  }
  return h;
}

function isExtensionInternalSender(sender) {
  if (!chrome.runtime?.id || sender?.id !== chrome.runtime.id || typeof sender.url !== "string") {
    return false;
  }
  try {
    const senderUrl = new URL(sender.url);
    return senderUrl.protocol === "chrome-extension:" && senderUrl.host === chrome.runtime.id;
  } catch (e) {
    return false;
  }
}

function clearAutoLockAlarm() {
  try {
    const res = chrome.alarms?.clear?.(AUTO_LOCK_ALARM_NAME);
    if (res && typeof res.catch === "function") {
      res.catch(() => {});
    }
  } catch (e) {
    // Ignore in mocks without alarms
  }
}

async function refreshAutoLock(minsOverride) {
  const mins = minsOverride !== undefined ? minsOverride : await getAutoLockMins();
  const deadline = mins > 0 ? Date.now() + mins * 60_000 : 0;
  inMemoryAutoLockDeadline = deadline;
  await sessionSet({ autoLockDeadline: deadline });

  if (mins > 0) {
    try {
      chrome.alarms?.create?.(AUTO_LOCK_ALARM_NAME, { delayInMinutes: mins });
    } catch (e) {
      // Ignore in restricted contexts
    }
  } else {
    clearAutoLockAlarm();
  }
  return deadline;
}

async function clearSessionSecrets(reason = "locked") {
  extensionSessionToken = null;
  inMemoryVault = null;
  inMemoryKey = null;
  inMemoryEnvelope = null;
  inMemoryEtag = null;
  inMemoryAutoLockDeadline = null;
  inMemoryUsername = "";

  clearAutoLockAlarm();
  await sessionRemove(SESSION_SECRET_KEYS);

  if (reason === "auto_locked" || reason === "key_rotated") {
    await sessionSet({
      lockState: reason === "auto_locked" ? "auto_locked" : "locked",
      lastLockReason: reason
    });
  }
  setLockBadge(true);
}

async function performLock({ reason = "locked", notifyServer = true } = {}) {
  let lockRequest = null;
  if (notifyServer) {
    const [token, serverUrl] = await Promise.all([getSessionToken(), getServerUrl()]);
    if (token) {
      lockRequest = {
        url: `${serverUrl}/api/vault/lock`,
        options: {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
            "X-Vault-Token": token
          }
        }
      };
    }
  }

  await clearSessionSecrets(reason);

  if (lockRequest) {
    try {
      await fetchWithTimeout(lockRequest.url, lockRequest.options);
    } catch (e) {
      // Local lock is authoritative if server notification fails.
    }
  }
}

async function commitUnlockedSession({
  vault,
  key,
  rawKeyB64,
  envelope,
  etag,
  token,
  username
}) {
  inMemoryVault = vault;
  inMemoryKey = key;
  inMemoryEnvelope = envelope;
  inMemoryEtag = etag || null;
  extensionSessionToken = token || null;
  inMemoryUsername = username || "";

  const mins = await getAutoLockMins();
  const deadline = mins > 0 ? Date.now() + mins * 60_000 : 0;
  inMemoryAutoLockDeadline = deadline;

  const sessionPayload = {
    vaultKeyB64: rawKeyB64,
    encryptedEnvelope: envelope,
    vaultEtag: etag || null,
    autoLockDeadline: deadline,
    lockState: "unlocked",
    lastUsername: inMemoryUsername
  };
  if (token) {
    sessionPayload.vaultSessionToken = token;
  }

  await sessionRemove(["lastLockReason", "vaultSessionToken"]);
  await sessionSet(sessionPayload);

  if (mins > 0) {
    try {
      chrome.alarms?.create?.(AUTO_LOCK_ALARM_NAME, { delayInMinutes: mins });
    } catch (e) {
      // Ignore in restricted contexts
    }
  } else {
    clearAutoLockAlarm();
  }
  setLockBadge(false);
}

async function persistUpdatedVault(vault, envelope, etag) {
  inMemoryVault = vault;
  inMemoryEnvelope = envelope;
  inMemoryEtag = etag || null;
  await sessionSet({
    encryptedEnvelope: envelope,
    vaultEtag: inMemoryEtag
  });
  await refreshAutoLock();
}

function isDeadlineExpired(deadline) {
  if (deadline === undefined || deadline === null || typeof deadline !== "number") {
    return true;
  }
  return deadline > 0 && Date.now() >= deadline;
}

/**
 * Ensure the extension holds an active decrypted vault in SW RAM,
 * transparently re-hydrating from chrome.storage.session after MV3 SW suspension.
 */
async function ensureUnlockedSession({ refreshTimer = true } = {}) {
  if (inMemoryVault && inMemoryKey && inMemoryEnvelope) {
    if (isDeadlineExpired(inMemoryAutoLockDeadline)) {
      await performLock({ reason: "auto_locked", notifyServer: true });
      throw new Error("Vault is locked");
    }
    if (refreshTimer) {
      await refreshAutoLock();
    }
    return {
      vault: inMemoryVault,
      key: inMemoryKey,
      envelope: inMemoryEnvelope,
      etag: inMemoryEtag,
      username: inMemoryUsername
    };
  }

  const data = await sessionGet([
    "vaultKeyB64",
    "encryptedEnvelope",
    "vaultEtag",
    "vaultSessionToken",
    "autoLockDeadline",
    "lockState",
    "lastUsername"
  ]);

  if (!data.vaultKeyB64 || !data.encryptedEnvelope || data.lockState !== "unlocked") {
    throw new Error("Vault is locked");
  }

  if (isDeadlineExpired(data.autoLockDeadline)) {
    await performLock({ reason: "auto_locked", notifyServer: true });
    throw new Error("Vault is locked");
  }

  const key = await Au1Crypto.importVaultKeyFromB64(data.vaultKeyB64, false);
  const { vault } = await Au1Crypto.decryptVaultEnvelope(data.encryptedEnvelope, key);

  inMemoryKey = key;
  inMemoryVault = vault;
  inMemoryEnvelope = data.encryptedEnvelope;
  inMemoryEtag = data.vaultEtag || null;
  inMemoryAutoLockDeadline = data.autoLockDeadline;
  extensionSessionToken = data.vaultSessionToken || null;
  inMemoryUsername = data.lastUsername || "";

  if (refreshTimer) {
    await refreshAutoLock();
  }

  return {
    vault: inMemoryVault,
    key: inMemoryKey,
    envelope: inMemoryEnvelope,
    etag: inMemoryEtag,
    username: inMemoryUsername
  };
}

async function refreshAutoLockIfUnlocked() {
  if (inMemoryKey && inMemoryVault && !isDeadlineExpired(inMemoryAutoLockDeadline)) {
    await refreshAutoLock();
    return;
  }
  const data = await sessionGet(["vaultKeyB64", "lockState", "autoLockDeadline"]);
  if (data.vaultKeyB64 && data.lockState === "unlocked" && !isDeadlineExpired(data.autoLockDeadline)) {
    await refreshAutoLock();
  }
}

// Startup & Alarm Lifecycle Listeners
if (chrome.runtime?.onStartup?.addListener) {
  chrome.runtime.onStartup.addListener(() => {
    clearSessionSecrets("locked").catch(() => {});
  });
}

if (chrome.alarms?.onAlarm?.addListener) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === AUTO_LOCK_ALARM_NAME) {
      performLock({ reason: "auto_locked", notifyServer: true }).catch(() => {});
    }
  });
}

// URL & Domain Validation Helpers
function isLoopbackHost(hostname) {
  const hostLower = String(hostname || "").toLowerCase();
  return hostLower === "localhost" || hostLower === "127.0.0.1" || hostLower === "[::1]";
}

function isLoopbackServerUrl(urlStr) {
  try {
    return isLoopbackHost(new URL(urlStr).hostname);
  } catch (e) {
    return false;
  }
}

function validateServerUrlInput(rawInput) {
  const input = rawInput === undefined || rawInput === null
    ? DEFAULT_SERVER_URL
    : String(rawInput);
  const rawTrimmed = input.trim();
  if (!rawTrimmed || !/^https?:\/\//i.test(rawTrimmed)) {
    return {
      ok: false,
      error: "Invalid server URL: must start with https:// (or http:// for localhost, 127.0.0.1, or [::1])"
    };
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(rawTrimmed);
  } catch (e) {
    return { ok: false, error: "Invalid server URL format" };
  }
  if (parsedUrl.username || parsedUrl.password) {
    return { ok: false, error: "Server URL must not include credentials" };
  }
  if (parsedUrl.search || parsedUrl.hash || rawTrimmed.includes("?") || rawTrimmed.includes("#")) {
    return { ok: false, error: "Server URL must not include query parameters or fragments" };
  }
  const hostLower = (parsedUrl.hostname || "").toLowerCase();
  if (!hostLower) {
    return { ok: false, error: "Server URL must include a valid hostname" };
  }
  if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isLoopbackHost(hostLower))) {
    return {
      ok: false,
      error: "Unsupported protocol: use https:// for remote servers (http:// is allowed only for localhost, 127.0.0.1, or [::1])"
    };
  }
  const cleanPath = parsedUrl.pathname.replace(/\/+$/, "");
  return { ok: true, serverUrl: `${parsedUrl.origin}${cleanPath}` };
}

function extractDomainHostname(urlStr) {
  try {
    if (!urlStr) return "";
    let formatted = urlStr.trim();
    if (!formatted.includes("://")) formatted = "https://" + formatted;
    return new URL(formatted).hostname.toLowerCase();
  } catch (e) {
    return "";
  }
}

function domainMatches(itemUrl, targetHost) {
  const itemHost = extractDomainHostname(itemUrl);
  if (!itemHost || !targetHost) return false;
  return itemHost === targetHost;
}

function itemMatchesHost(item, targetHost) {
  if (!item || !targetHost) return false;
  if (domainMatches(item.url, targetHost)) return true;
  if (Array.isArray(item.urls) && item.urls.some(url => domainMatches(url, targetHost))) return true;
  return Boolean(typeof item.rpId === "string" && item.rpId.toLowerCase() === targetHost);
}

function resolveVerifiedSenderHost(sender, requestedHost = "") {
  const requested = String(requestedHost || "").toLowerCase().trim();
  const reqHost = extractDomainHostname(requested) || requested;
  const isExtensionInternal = Boolean(sender?.url && sender.url.startsWith("chrome-extension://"));

  if (isExtensionInternal) {
    return {
      ok: true,
      isExtensionInternal: true,
      host: extractDomainHostname(reqHost) || reqHost
    };
  }

  if (!(sender && sender.tab && sender.tab.url)) {
    return { ok: false, error: "Missing sender tab URL" };
  }

  let tabUrl;
  try {
    tabUrl = new URL(sender.tab.url);
  } catch (e) {
    return { ok: false, error: "Invalid tab URL" };
  }

  const tabHost = (tabUrl.hostname || "").toLowerCase().trim();
  if (!tabHost) {
    return { ok: false, error: "Invalid tab host" };
  }

  if (sender.url && sender.url !== "null") {
    let frameUrl;
    try {
      frameUrl = new URL(sender.url);
    } catch (e) {
      return { ok: false, error: "Invalid sender frame URL" };
    }
    if (frameUrl.origin !== "null" && frameUrl.origin !== tabUrl.origin) {
      return { ok: false, error: "Security violation: Frame origin mismatch with tab origin" };
    }
  }

  if (reqHost && tabHost !== reqHost) {
    console.warn(`[Security Alert] Rejected spoofed credential query. Tab origin: ${tabHost}, Requested host: ${reqHost}`);
    return { ok: false, error: "Security violation: Host mismatch between tab and query" };
  }

  return { ok: true, isExtensionInternal: false, host: tabHost };
}

// Pure Vault Mutation & Merge Helpers
function cloneJson(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function generateItemId() {
  const idBytes = new Uint8Array(6);
  crypto.getRandomValues(idBytes);
  const idHex = Array.from(idBytes, b => b.toString(16).padStart(2, "0")).join("");
  return `item_${Date.now()}_${idHex}`;
}

function applyItemSave(vault, itemInput, nowSec = Math.floor(Date.now() / 1000)) {
  const nextVault = cloneJson(vault || { version: 1, items: [] });
  const items = Array.isArray(nextVault.items) ? nextVault.items : [];
  const itemToSave = cloneJson(itemInput || {});
  if (!itemToSave.id) {
    itemToSave.id = generateItemId();
  }
  itemToSave.updated_at = nowSec;

  const idx = items.findIndex(it => it && it.id === itemToSave.id);
  if (idx >= 0) {
    items[idx] = Object.assign({}, items[idx], itemToSave);
  } else {
    items.push(itemToSave);
  }

  nextVault.items = items;
  nextVault.updated_at = nowSec;
  return { vault: nextVault, item: idx >= 0 ? items[idx] : itemToSave };
}

function applyItemDelete(vault, itemId, permanent, nowSec = Math.floor(Date.now() / 1000)) {
  const nextVault = cloneJson(vault || { version: 1, items: [] });
  const items = Array.isArray(nextVault.items) ? nextVault.items : [];
  const idx = items.findIndex(it => it && it.id === itemId);
  if (idx >= 0) {
    if (permanent) {
      items.splice(idx, 1);
    } else {
      items[idx] = Object.assign({}, items[idx], {
        trashed: true,
        trashed_at: nowSec,
        updated_at: nowSec
      });
    }
  }
  nextVault.items = items;
  nextVault.updated_at = nowSec;
  return { vault: nextVault };
}

function itemTimestamp(item) {
  return Math.max(Number(item?.updated_at) || 0, Number(item?.trashed_at) || 0);
}

function mergeVaultsLWW(baseVault, remoteVault) {
  const merged = Object.assign({}, baseVault || {}, remoteVault || {});
  merged.version = remoteVault?.version ?? baseVault?.version ?? 1;
  if (baseVault?.created_at !== undefined && merged.created_at === undefined) {
    merged.created_at = baseVault.created_at;
  }

  // Ordered union of folders
  const folderSet = new Set();
  const mergedFolders = [];
  for (const list of [remoteVault?.folders, baseVault?.folders]) {
    if (!Array.isArray(list)) continue;
    for (const f of list) {
      if (typeof f === "string" && !folderSet.has(f)) {
        folderSet.add(f);
        mergedFolders.push(f);
      }
    }
  }
  if (mergedFolders.length > 0 || Array.isArray(remoteVault?.folders) || Array.isArray(baseVault?.folders)) {
    merged.folders = mergedFolders;
  }

  // Deterministic LWW merge by item id
  const byId = new Map();
  const order = [];
  for (const it of Array.isArray(remoteVault?.items) ? remoteVault.items : []) {
    if (!it || !it.id) continue;
    byId.set(it.id, cloneJson(it));
    order.push(it.id);
  }
  for (const it of Array.isArray(baseVault?.items) ? baseVault.items : []) {
    if (!it || !it.id) continue;
    if (!byId.has(it.id)) {
      byId.set(it.id, cloneJson(it));
      order.push(it.id);
    } else {
      const remoteItem = byId.get(it.id);
      if (itemTimestamp(it) > itemTimestamp(remoteItem)) {
        byId.set(it.id, cloneJson(it));
      }
    }
  }

  merged.items = order.map(id => byId.get(id));
  return merged;
}

function matchLoginsForHost(items, targetHost) {
  return (Array.isArray(items) ? items : []).filter(it => {
    if (!it || it.trashed || it.archived) return false;
    return itemMatchesHost(it, targetHost);
  });
}

function buildLoginSuggestion(items, creds, host) {
  const inputUser = (creds.username || "").toLowerCase();
  const matches = (Array.isArray(items) ? items : []).filter(it => {
    if (!it || it.trashed || it.archived) return false;
    return itemMatchesHost(it, host);
  });

  if (matches.length === 0) {
    return {
      actionType: "new",
      host,
      username: creds.username,
      password: creds.password,
      title: host.charAt(0).toUpperCase() + host.slice(1)
    };
  }

  const sameUser = matches.find(m => (m.username || m.user || "").toLowerCase() === inputUser);
  if (sameUser) {
    if (sameUser.password === creds.password) return null;
    return {
      actionType: "update",
      id: sameUser.id,
      host,
      username: creds.username,
      password: creds.password,
      title: sameUser.title
    };
  }

  return {
    actionType: "add_account",
    host,
    username: creds.username,
    password: creds.password,
    title: host.charAt(0).toUpperCase() + host.slice(1)
  };
}

// Single-flight guard for auth & PBKDF2 key derivation
async function withUnlockLock(fn) {
  if (unlockInFlight) {
    throw new Error("Unlock already in progress. Please wait.");
  }
  unlockInFlight = true;
  try {
    return await fn();
  } finally {
    unlockInFlight = false;
  }
}

function hasKdfChanged(prevEnvelope, nextEnvelope) {
  if (!prevEnvelope?.kdf || !nextEnvelope?.kdf) return false;
  return (
    prevEnvelope.kdf.salt_base64 !== nextEnvelope.kdf.salt_base64 ||
    prevEnvelope.kdf.iterations !== nextEnvelope.kdf.iterations
  );
}

async function fetchBlobAndDecrypt({ serverUrl, token, password, username }) {
  const headers = token
    ? { Authorization: `Bearer ${token}`, "X-Vault-Token": token }
    : await getAuthHeaders();

  const blobRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, { headers });
  const blobData = await readJsonSafe(blobRes);
  if (!blobRes.ok || blobData.error || !blobData.envelope) {
    throw new Error(blobData.error || "Failed to retrieve encrypted vault blob");
  }

  let decrypted;
  try {
    decrypted = await Au1Crypto.decryptVaultEnvelope(blobData.envelope, password);
  } catch (err) {
    throw new Error("Incorrect master password or corrupted vault envelope");
  }

  await commitUnlockedSession({
    vault: decrypted.vault,
    key: decrypted.key,
    rawKeyB64: decrypted.rawKeyB64,
    envelope: blobData.envelope,
    etag: blobData.etag || null,
    token: token || null,
    username: username || ""
  });

  return {
    success: true,
    unlocked: true,
    data: {
      unlocked: true,
      username: username || "",
      mode: blobData.mode || (username ? "multi_user" : "single_user"),
      item_count: Array.isArray(decrypted.vault?.items) ? decrypted.vault.items.length : 0
    },
    serverUrl
  };
}

async function handleZkRegister(serverUrl, request) {
  const username = typeof request.username === "string" ? request.username.trim() : "";
  const password = typeof request.password === "string" ? request.password : "";
  if (!USERNAME_PATTERN.test(username)) {
    throw new Error("Username must be 3-32 characters (letters, numbers, _, -, .)");
  }
  if (!password) {
    throw new Error("Master password is required");
  }
  if (request.confirmPassword !== undefined && request.confirmPassword !== password) {
    throw new Error("Passwords do not match");
  }

  const iterations = Au1Crypto.DEFAULT_KDF_ITERATIONS;
  const authSaltB64 = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
  const authProofB64 = await Au1Crypto.deriveAuthProofBase64(password, authSaltB64, iterations);
  const created = await Au1Crypto.createEmptyEncryptedVault(password, iterations);

  const res = await fetchWithTimeout(`${serverUrl}/api/auth/zk/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      auth_salt_base64: authSaltB64,
      auth_proof_base64: authProofB64,
      kdf_iterations: iterations,
      envelope: created.envelope
    })
  });
  const data = await readJsonSafe(res);
  if (!res.ok || data.error) {
    throw new Error(data.error || "Account registration failed");
  }

  const token = data.token || data.session_token;
  if (!token) {
    throw new Error("Server did not return a session token");
  }

  await commitUnlockedSession({
    vault: created.vault,
    key: created.key,
    rawKeyB64: created.rawKeyB64,
    envelope: created.envelope,
    etag: data.etag || null,
    token,
    username: data.username || username
  });

  return {
    success: true,
    unlocked: true,
    data: {
      unlocked: true,
      username: data.username || username,
      item_count: 0
    },
    serverUrl
  };
}

async function handleZkUnlock(serverUrl, request) {
  const password = typeof request.password === "string" ? request.password : "";
  if (!password) {
    throw new Error("Master password is required");
  }
  const rawUsername = typeof request.username === "string" ? request.username.trim() : "";
  const totpCode = typeof request.totp_code === "string" ? request.totp_code.trim() : "";
  const loopback = isLoopbackServerUrl(serverUrl);

  // Single-user loopback check when no username is supplied
  if (!rawUsername || rawUsername === "Local Vault") {
    if (!loopback) {
      throw new Error("Username is required for remote servers");
    }
    const statusRes = await fetchWithTimeout(`${serverUrl}/api/vault/status`, {
      headers: await getAuthHeaders()
    });
    const statusData = await readJsonSafe(statusRes);
    if (!statusRes.ok) {
      throw new Error(statusData.error || "Local vault server unavailable");
    }
    if (statusData.user_count === 0 || statusData.mode === "single_user") {
      return await fetchBlobAndDecrypt({
        serverUrl,
        token: null,
        password,
        username: ""
      });
    }
    throw new Error("Username is required");
  }

  // Multi-user / remote Zero-Knowledge login
  const preRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/prelogin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: rawUsername })
  });
  const preData = await readJsonSafe(preRes);
  if (!preRes.ok || preData.error) {
    throw new Error(preData.error || "Pre-login failed");
  }

  if (preData.mode === "legacy_upgrade_required") {
    return {
      success: false,
      legacy_upgrade_required: true,
      mode: "legacy_upgrade_required",
      error: "This account hasn't enabled Zero-Knowledge extension auth yet. Sign in once on the Web Vault to upgrade your account automatically, then unlock here.",
      serverUrl
    };
  }

  if (!preData.auth_salt_base64) {
    throw new Error("Server response missing auth_salt_base64");
  }
  const iterations = Number(preData.kdf_iterations) || Au1Crypto.DEFAULT_KDF_ITERATIONS;
  const authProofB64 = await Au1Crypto.deriveAuthProofBase64(password, preData.auth_salt_base64, iterations);

  const loginBody = { username: rawUsername, auth_proof_base64: authProofB64 };
  if (totpCode) loginBody.totp_code = totpCode;

  const loginRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(loginBody)
  });
  const loginData = await readJsonSafe(loginRes);
  if (!loginRes.ok || loginData.error) {
    throw new Error(loginData.error || "Incorrect master password or username");
  }

  if (loginData.requires_2fa) {
    await clearSessionSecrets("locked");
    return {
      success: true,
      requires_2fa: true,
      temp_token: loginData.temp_token,
      username: loginData.username || rawUsername,
      serverUrl
    };
  }

  const token = loginData.token || loginData.session_token;
  if (!token) {
    throw new Error("Server did not return a session token");
  }

  return await fetchBlobAndDecrypt({
    serverUrl,
    token,
    password,
    username: loginData.username || rawUsername
  });
}

async function handleVerify2faAndDecrypt(serverUrl, request) {
  const tempToken = typeof request.temp_token === "string" ? request.temp_token.trim() : "";
  const totpCode = typeof request.totp_code === "string" ? request.totp_code.trim() : "";
  const password = typeof request.password === "string" ? request.password : "";
  const username = typeof request.username === "string" ? request.username.trim() : "";

  if (!tempToken || !totpCode) {
    throw new Error("2FA token and verification code are required");
  }
  if (!password) {
    throw new Error("Master password is required to decrypt vault locally");
  }

  const res = await fetchWithTimeout(`${serverUrl}/api/auth/2fa/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ temp_token: tempToken, totp_code: totpCode })
  });
  const data = await readJsonSafe(res);
  if (!res.ok || data.error) {
    throw new Error(data.error || "Invalid 2FA code");
  }

  const token = data.token || data.session_token;
  if (!token) {
    throw new Error("Server did not return a session token after 2FA");
  }

  return await fetchBlobAndDecrypt({
    serverUrl,
    token,
    password,
    username: data.username || username
  });
}

/**
 * Mutate the local vault, encrypt locally with cached K_vault + rotated IV,
 * and PUT /api/vault/blob with deterministic 409 LWW conflict resolution.
 */
async function commitVaultMutation(serverUrl, mutateFn) {
  const session = await ensureUnlockedSession();
  const baseVault = cloneJson(session.vault);
  let candidateVault = mutateFn(baseVault);
  let workingEnvelope = session.envelope;
  let workingEtag = session.etag;

  for (let attempt = 0; attempt <= MAX_CONFLICT_RETRIES; attempt += 1) {
    const newEnvelope = await Au1Crypto.encryptVaultEnvelope(
      candidateVault,
      session.key,
      workingEnvelope.kdf
    );
    const putPayload = { envelope: newEnvelope };
    if (workingEtag) {
      putPayload.expected_etag = workingEtag;
    }

    const putHeaders = await getAuthHeaders({ "Content-Type": "application/json" });
    const putRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, {
      method: "PUT",
      headers: putHeaders,
      body: JSON.stringify(putPayload)
    });

    if (putRes.status === 401) {
      await clearSessionSecrets("locked");
      throw new Error("Vault session expired. Please unlock again.");
    }

    if (putRes.status === 409) {
      if (attempt >= MAX_CONFLICT_RETRIES) {
        throw new Error("Sync conflict: vault was modified concurrently. Please retry.");
      }

      const getRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, {
        headers: await getAuthHeaders()
      });
      if (getRes.status === 401) {
        await clearSessionSecrets("locked");
        throw new Error("Vault session expired. Please unlock again.");
      }
      const remoteData = await readJsonSafe(getRes);
      if (!getRes.ok || !remoteData.envelope) {
        throw new Error(remoteData.error || "Failed to fetch latest vault during conflict merge");
      }

      if (hasKdfChanged(workingEnvelope, remoteData.envelope)) {
        await performLock({ reason: "key_rotated", notifyServer: false });
        throw new Error("Vault encryption key changed remotely. Please unlock again.");
      }

      let decryptedRemote;
      try {
        decryptedRemote = await Au1Crypto.decryptVaultEnvelope(remoteData.envelope, session.key);
      } catch (err) {
        await performLock({ reason: "key_rotated", notifyServer: false });
        throw new Error("Vault encryption key changed remotely. Please unlock again.");
      }

      const merged = mergeVaultsLWW(baseVault, decryptedRemote.vault);
      candidateVault = mutateFn(merged);
      workingEnvelope = remoteData.envelope;
      workingEtag = remoteData.etag || null;
      continue;
    }

    const putJson = await readJsonSafe(putRes);
    if (!putRes.ok || putJson.error) {
      throw new Error(putJson.error || `Failed to save vault (${putRes.status})`);
    }

    const nextEtag = putJson.etag || workingEtag;
    await persistUpdatedVault(candidateVault, newEnvelope, nextEtag);
    return { data: putJson, vault: candidateVault };
  }

  throw new Error("Failed to save vault after conflict retries");
}

async function fetchWithFallback(serverUrl, primaryPath, fallbackPath, options = {}) {
  const headers = await getAuthHeaders(options.headers || {});
  const res = await fetchWithTimeout(`${serverUrl}${primaryPath}`, { ...options, headers });
  if (res.status === 401) {
    await clearSessionSecrets("locked");
    throw new Error("Vault session expired. Please unlock again.");
  }
  const data = await readJsonSafe(res);
  if (res.ok && (!options.requireSuccessField || data.success)) {
    return { res, data };
  }
  if (res.status !== 404) {
    if (data.error) throw new Error(data.error);
    if (!res.ok) throw new Error(`Request failed (${res.status})`);
    return { res, data };
  }

  const fbRes = await fetchWithTimeout(`${serverUrl}${fallbackPath}`, { ...options, headers });
  if (fbRes.status === 401) {
    await clearSessionSecrets("locked");
    throw new Error("Vault session expired. Please unlock again.");
  }
  const fbData = await readJsonSafe(fbRes);
  if (!fbRes.ok || fbData.error) {
    throw new Error(fbData.error || `Request failed (${fbRes.status})`);
  }
  return { res: fbRes, data: fbData };
}

async function refreshVaultAfterSyncPull(serverUrl, pullData) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const blobRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, {
    headers: await getAuthHeaders()
  });
  if (blobRes.status === 401) {
    await clearSessionSecrets("locked");
    throw new Error("Vault session expired. Please unlock again.");
  }
  const blobData = await readJsonSafe(blobRes);
  if (!blobRes.ok || !blobData.envelope) {
    throw new Error(blobData.error || "Failed to fetch vault blob after sync pull");
  }

  if (hasKdfChanged(session.envelope, blobData.envelope)) {
    await performLock({ reason: "key_rotated", notifyServer: false });
    throw new Error("Cloud vault encryption key changed. Please unlock again.");
  }

  let decrypted;
  try {
    decrypted = await Au1Crypto.decryptVaultEnvelope(blobData.envelope, session.key);
  } catch (err) {
    await performLock({ reason: "key_rotated", notifyServer: false });
    throw new Error("Cloud vault encryption key changed. Please unlock again.");
  }

  await persistUpdatedVault(decrypted.vault, blobData.envelope, blobData.etag || null);
  const out = { ...pullData };
  if (out.item_count === undefined) {
    out.item_count = Array.isArray(decrypted.vault?.items) ? decrypted.vault.items.length : 0;
  }
  return out;
}

// Chrome Runtime Message Dispatcher
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  (async () => {
    try {
      if (POPUP_ONLY_ACTIONS.has(request.action) && !isExtensionInternalSender(sender)) {
        sendResponse({ success: false, error: "This action is available only to extension pages" });
        return;
      }

      const serverUrl = await getServerUrl();

      if (request.action === "getServerUrl") {
        sendResponse({ success: true, serverUrl });
        return;
      }

      if (request.action === "setServerUrl") {
        const check = validateServerUrlInput(request.serverUrl);
        if (!check.ok) {
          sendResponse({ success: false, error: check.error });
          return;
        }
        if (chrome.storage?.local) {
          await chrome.storage.local.set({ serverUrl: check.serverUrl });
        }
        await clearSessionSecrets("locked");
        sendResponse({ success: true, serverUrl: check.serverUrl });
        return;
      }

      if (request.action === "getAutoLockMins") {
        const autoLockMins = await getAutoLockMins();
        sendResponse({ success: true, autoLockMins });
        return;
      }

      if (request.action === "setAutoLockMins") {
        const val = Number(request.autoLockMins);
        if (!Number.isInteger(val) || !ALLOWED_AUTO_LOCK_MINS.has(val)) {
          sendResponse({ success: false, error: "Invalid auto-lock timeout" });
          return;
        }
        if (chrome.storage?.local) {
          await chrome.storage.local.set({ autoLockMins: val });
        }
        const sessionData = await sessionGet(["vaultKeyB64", "lockState"]);
        if ((inMemoryKey && inMemoryVault) || (sessionData.vaultKeyB64 && sessionData.lockState === "unlocked")) {
          await refreshAutoLock(val);
        }
        sendResponse({ success: true, autoLockMins: val });
        return;
      }

      if (request.action === "getStatus") {
        let localSession = null;
        try {
          localSession = await ensureUnlockedSession({ refreshTimer: false });
        } catch (e) {
          localSession = null;
        }

        if (localSession) {
          setLockBadge(false);
          let serverMeta = {};
          try {
            const res = await fetchWithTimeout(`${serverUrl}/api/vault/status`, {
              headers: await getAuthHeaders()
            });
            if (res.ok) serverMeta = await readJsonSafe(res);
          } catch (e) {
            serverMeta = { offline: true };
          }
          sendResponse({
            success: true,
            data: {
              ...serverMeta,
              unlocked: true,
              username: localSession.username || undefined,
              lastLockReason: null
            },
            serverUrl
          });
          return;
        }

        const sessionMeta = await sessionGet(["lastLockReason"]);
        const res = await fetchWithTimeout(`${serverUrl}/api/vault/status`, {
          headers: await getAuthHeaders()
        });
        const serverData = await readJsonSafe(res);
        // Never treat server-reported unlocked/session_token as an unlocked local ZK session
        sendResponse({
          success: true,
          data: {
            exists: serverData.exists,
            mode: serverData.mode,
            user_count: serverData.user_count,
            unlocked: false,
            lastLockReason: sessionMeta.lastLockReason || null
          },
          serverUrl
        });
        return;
      }

      if (request.action === "register") {
        const result = await withUnlockLock(() => handleZkRegister(serverUrl, request));
        sendResponse(result);
        return;
      }

      if (request.action === "unlock") {
        const result = await withUnlockLock(() => handleZkUnlock(serverUrl, request));
        sendResponse(result);
        return;
      }

      if (request.action === "verify2faAndDecrypt") {
        const result = await withUnlockLock(() => handleVerify2faAndDecrypt(serverUrl, request));
        sendResponse(result);
        return;
      }

      if (request.action === "lock") {
        await performLock({ reason: "locked", notifyServer: true });
        sendResponse({ success: true, data: { locked: true } });
        return;
      }

      if (request.action === "getItems") {
        const session = await ensureUnlockedSession();
        sendResponse({
          success: true,
          items: Array.isArray(session.vault?.items) ? session.vault.items : []
        });
        return;
      }

      if (request.action === "saveItem") {
        if (!request.item || typeof request.item !== "object") {
          throw new Error("Invalid vault item payload");
        }
        const itemToSave = request.item.id
          ? request.item
          : { ...request.item, id: generateItemId() };
        const saved = await commitVaultMutation(serverUrl, (vault) => {
          return applyItemSave(vault, itemToSave).vault;
        });
        sendResponse({
          success: true,
          data: { ...saved.data, saved: true, count: saved.vault.items.length }
        });
        return;
      }

      if (request.action === "deleteItem") {
        if (!request.id) {
          throw new Error("Item id is required");
        }
        const deleted = await commitVaultMutation(serverUrl, (vault) => {
          return applyItemDelete(vault, request.id, Boolean(request.permanent)).vault;
        });
        sendResponse({
          success: true,
          data: { ...deleted.data, saved: true, count: deleted.vault.items.length }
        });
        return;
      }

      if (request.action === "getLoginsForHost") {
        const resolved = resolveVerifiedSenderHost(sender, request.host);
        if (!resolved.ok) {
          sendResponse({ success: false, error: resolved.error, matched: [] });
          return;
        }
        const session = await ensureUnlockedSession();
        const items = Array.isArray(session.vault?.items) ? session.vault.items : [];
        const matched = matchLoginsForHost(items, resolved.host);
        sendResponse({ success: true, matched, total: items.length });
        return;
      }

      if (request.action === "getSyncStatus") {
        const { data } = await fetchWithFallback(serverUrl, "/api/sync/status", "/api/gdrive/status", {
          method: "GET"
        });
        sendResponse({ success: true, data });
        return;
      }

      if (request.action === "syncPush") {
        await ensureUnlockedSession();
        const { data } = await fetchWithFallback(serverUrl, "/api/sync/push", "/api/gdrive/sync-push", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          requireSuccessField: true
        });
        sendResponse({ success: true, data });
        return;
      }

      if (request.action === "syncPull") {
        await ensureUnlockedSession();
        const { data } = await fetchWithFallback(serverUrl, "/api/sync/pull", "/api/gdrive/sync-pull", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          requireSuccessField: true
        });
        const mergedResult = await refreshVaultAfterSyncPull(serverUrl, data);
        sendResponse({ success: true, data: mergedResult });
        return;
      }

      if (request.action === "autofill") {
        const itemId = typeof request.itemId === "string" ? request.itemId : "";
        if (!itemId) {
          sendResponse({ success: false, error: "Item id is required for autofill" });
          return;
        }
        const session = await ensureUnlockedSession();
        const item = (Array.isArray(session.vault?.items) ? session.vault.items : [])
          .find(candidate => candidate && candidate.id === itemId && !candidate.trashed && !candidate.archived);
        if (!item) {
          sendResponse({ success: false, error: "Vault item is unavailable for autofill" });
          return;
        }

        chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
          if (chrome.runtime.lastError) {
            sendResponse({ success: false, error: chrome.runtime.lastError.message || "Failed to query active tab" });
            return;
          }
          const activeTab = tabs?.[0];
          if (!activeTab?.id) {
            sendResponse({ success: false, error: "No active tab found for autofill" });
            return;
          }

          let activeHost = "";
          try {
            const activeUrl = new URL(activeTab.url);
            if (activeUrl.protocol === "http:" || activeUrl.protocol === "https:") {
              activeHost = activeUrl.hostname.toLowerCase();
            }
          } catch (e) {
            activeHost = "";
          }
          if (!activeHost) {
            sendResponse({ success: false, error: "Unable to verify the active website for autofill" });
            return;
          }

          try {
            const latestSession = await ensureUnlockedSession();
            const latestItem = (Array.isArray(latestSession.vault?.items) ? latestSession.vault.items : [])
              .find(candidate => candidate && candidate.id === itemId && !candidate.trashed && !candidate.archived);
            if (!latestItem) {
              sendResponse({ success: false, error: "Vault item is unavailable for autofill" });
              return;
            }
            if (!itemMatchesHost(latestItem, activeHost)) {
              sendResponse({ success: false, error: "This item is not approved for the active website" });
              return;
            }

            chrome.tabs.sendMessage(activeTab.id, {
              action: "fillCredentials",
              host: activeHost,
              username: latestItem.username || latestItem.user || "",
              password: latestItem.password || "",
              totp: latestItem.totp || ""
            }, (tabResponse) => {
              if (chrome.runtime.lastError) {
                sendResponse({ success: false, error: chrome.runtime.lastError.message || "Content script unavailable on active tab" });
                return;
              }
              if (!tabResponse || tabResponse.filled === false || tabResponse.success === false) {
                sendResponse({ success: false, error: tabResponse?.error || "Autofill failed in target tab" });
                return;
              }
              sendResponse({ success: true, data: tabResponse });
            });
          } catch (err) {
            sendResponse({ success: false, error: err.message || "Autofill failed" });
          }
        });
        return;
      }

      if (request.action === "inspectLoginSubmit") {
        const creds = request.creds;
        if (!creds || !creds.password) {
          sendResponse({ success: false });
          return;
        }
        const resolved = resolveVerifiedSenderHost(sender, creds.host);
        if (!resolved.ok) {
          sendResponse({ success: false, error: resolved.error });
          return;
        }
        if (!resolved.host) {
          sendResponse({ success: false, error: "Invalid host" });
          return;
        }

        const session = await ensureUnlockedSession();
        const suggestion = buildLoginSuggestion(session.vault?.items, creds, resolved.host);
        sendResponse({ success: true, suggestion });
        return;
      }

      sendResponse({ success: false, error: "Unknown action" });
    } catch (err) {
      sendResponse({ success: false, error: err.message || "Execution error" });
    }
  })();
  return true;
});
