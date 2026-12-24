// Au1Password Chrome Extension - Zero-Knowledge MV3 Background Service Worker
if (typeof Au1Crypto === "undefined" && typeof importScripts === "function") {
  importScripts("scripts/crypto.js");
}

const DEFAULT_SERVER_URL = "https://au1password.onrender.com";
const AUTO_LOCK_ALARM_NAME = "au1_auto_lock";
const DEFAULT_AUTO_LOCK_MINS = 15;
const MAX_AUTO_LOCK_MINS = 1440;
const ALLOWED_AUTO_LOCK_MINS = new Set([0, 5, 15, 30, 60]);
const AUTO_LOCK_REFRESH_THROTTLE_MS = 10_000;
const PIN_PBKDF2_ITERATIONS = 210000;
const DEFAULT_PIN_MAX_ATTEMPTS = 5;
const PIN_PATTERN = /^\d{4,8}$/;
const USERNAME_PATTERN = /^[a-zA-Z0-9_.-]{3,32}$/;
const MAX_CONFLICT_RETRIES = 2;
const PENDING_SAVE_TTL_MS = 60_000;
const PENDING_UNLOCK_TTL_MS = 5 * 60_000;

const DEFAULT_EXT_SETTINGS = {
  showAutofillIcon: true,
  showAutofillDropdown: true,
  showSaveBanner: true,
  showInlineToast: true,
  enablePasskeys: true,
  autoLockEnabled: true,
  autoLockMins: 15,
  lockMode: "master" // "master" | "pin"
};

const POPUP_ONLY_ACTIONS = new Set([
  "lock",
  "register",
  "unlock",
  "verify2faAndDecrypt",
  "useBackupCodeAndDecrypt",
  "getRecoveryState",
  "enrollRecovery",
  "rotateRecovery",
  "revokeRecovery",
  "stageBackupCodes",
  "activateBackupCodes",
  "cancelBackupCodes",
  "startRecoveryRestore",
  "completeRecoveryRestore",
  "cancelRecoveryRestore",
  "generateRecoveryKeyPair",
  "getItems",
  "refreshVaultFromServer",
  "deleteItem",
  "setServerUrl",
  "setAutoLockMins",
  "updateExtSettings",
  "setPinLock",
  "clearPinLock",
  "unlockWithPin",
  "getNeverSaveOrigins",
  "removeNeverSaveOrigin",
  "clearNeverSaveOrigins",
  "getSyncStatus",
  "syncPush",
  "syncPull",
  "autofill"
]);

const PIN_SESSION_KEYS = [
  "pinWrappedKey",
  "pinSalt",
  "pinIv",
  "pinAttempts",
  "pinMaxAttempts"
];

const VAULT_SESSION_SECRET_KEYS = [
  "vaultKeyB64",
  "encryptedEnvelope",
  "vaultEtag",
  "vaultSessionToken",
  "autoLockDeadline",
  "lastUsername",
  "vaultAccountId",
  "lockState",
  "lastLockReason"
];

const SESSION_SECRET_KEYS = [
  ...VAULT_SESSION_SECRET_KEYS,
  ...PIN_SESSION_KEYS,
  "pendingLoginSaves",
  "pendingUnlockTab"
];

// Ephemeral RAM state (wiped on MV3 SW suspension; re-hydrated from chrome.storage.session)
let extensionSessionToken = null;
let inMemoryVault = null;
let inMemoryKey = null;
let inMemoryEnvelope = null;
let inMemoryEtag = null;
let inMemoryAutoLockDeadline = null;
let inMemoryUsername = "";
let inMemoryAccountId = null;
let unlockInFlight = false;
let inMemoryRecoveryContext = null;
let unlockPopupWindowId = null;
let lastAutoLockRefreshAt = 0;
let lastAutoLockRefreshMins = null;

function zeroBytesArray(arr) {
  if (arr && typeof arr.fill === "function") {
    try { arr.fill(0); } catch (_) {}
  }
}

function wipeInMemoryRecoveryContext() {
  if (inMemoryRecoveryContext?.replacementKey?.scalarBytes) {
    zeroBytesArray(inMemoryRecoveryContext.replacementKey.scalarBytes);
  }
  inMemoryRecoveryContext = null;
}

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

function normalizeExtSettings(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const mins = Number(src.autoLockMins);
  return {
    showAutofillIcon: typeof src.showAutofillIcon === "boolean" ? src.showAutofillIcon : DEFAULT_EXT_SETTINGS.showAutofillIcon,
    showAutofillDropdown: typeof src.showAutofillDropdown === "boolean" ? src.showAutofillDropdown : DEFAULT_EXT_SETTINGS.showAutofillDropdown,
    showSaveBanner: typeof src.showSaveBanner === "boolean" ? src.showSaveBanner : DEFAULT_EXT_SETTINGS.showSaveBanner,
    showInlineToast: typeof src.showInlineToast === "boolean" ? src.showInlineToast : DEFAULT_EXT_SETTINGS.showInlineToast,
    enablePasskeys: typeof src.enablePasskeys === "boolean" ? src.enablePasskeys : DEFAULT_EXT_SETTINGS.enablePasskeys,
    autoLockEnabled: typeof src.autoLockEnabled === "boolean" ? src.autoLockEnabled : DEFAULT_EXT_SETTINGS.autoLockEnabled,
    autoLockMins: Number.isInteger(mins) && mins >= 1 && mins <= MAX_AUTO_LOCK_MINS ? mins : DEFAULT_EXT_SETTINGS.autoLockMins,
    lockMode: src.lockMode === "pin" || src.lockMode === "master" ? src.lockMode : DEFAULT_EXT_SETTINGS.lockMode
  };
}

async function getExtSettings() {
  try {
    if (chrome.storage?.local) {
      const data = await chrome.storage.local.get(["extSettings", "autoLockMins"]);
      if (data?.extSettings && typeof data.extSettings === "object" && !Array.isArray(data.extSettings)) {
        return normalizeExtSettings(data.extSettings);
      }
      if (data?.autoLockMins !== undefined && data.autoLockMins !== null && typeof data.autoLockMins !== "boolean") {
        const legacyMins = Number(data.autoLockMins);
        if (legacyMins === 0) {
          return { ...DEFAULT_EXT_SETTINGS, autoLockEnabled: false, autoLockMins: DEFAULT_AUTO_LOCK_MINS };
        }
        if (Number.isInteger(legacyMins) && legacyMins >= 1 && legacyMins <= MAX_AUTO_LOCK_MINS) {
          return { ...DEFAULT_EXT_SETTINGS, autoLockEnabled: true, autoLockMins: legacyMins };
        }
      }
    }
  } catch (e) {
    // Ignore storage errors
  }
  return { ...DEFAULT_EXT_SETTINGS };
}

async function getPinStatusSnapshot(unlockedOverride = null) {
  const data = await sessionGet([
    ...PIN_SESSION_KEYS,
    "encryptedEnvelope",
    "lastLockReason",
    "vaultKeyB64",
    "lockState",
    "autoLockDeadline"
  ]);
  const isUnlocked = unlockedOverride !== null
    ? Boolean(unlockedOverride)
    : Boolean(
      (inMemoryKey && inMemoryVault && !isDeadlineExpired(inMemoryAutoLockDeadline)) ||
      (data.vaultKeyB64 && data.encryptedEnvelope && data.lockState === "unlocked" && !isDeadlineExpired(data.autoLockDeadline))
    );
  const pinConfigured = Boolean(data.pinWrappedKey && data.pinSalt && data.pinIv);
  const pinUnlockAvailable = Boolean(!isUnlocked && pinConfigured && data.encryptedEnvelope);
  return {
    isUnlocked,
    pinConfigured,
    pinUnlockAvailable,
    lastLockReason: data.lastLockReason || null
  };
}

async function setExtSettings(patch) {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
    return { success: false, error: "invalid_settings_payload" };
  }

  const current = await getExtSettings();
  const next = { ...current };
  const booleanKeys = [
    "showAutofillIcon",
    "showAutofillDropdown",
    "showSaveBanner",
    "showInlineToast",
    "enablePasskeys",
    "autoLockEnabled"
  ];
  for (const key of booleanKeys) {
    if (Object.prototype.hasOwnProperty.call(patch, key) && patch[key] !== undefined) {
      if (typeof patch[key] !== "boolean") {
        return { success: false, error: `Invalid boolean value for ${key}` };
      }
      next[key] = patch[key];
    }
  }

  if (Object.prototype.hasOwnProperty.call(patch, "autoLockMins") && patch.autoLockMins !== undefined) {
    if (
      typeof patch.autoLockMins !== "number" ||
      !Number.isInteger(patch.autoLockMins) ||
      patch.autoLockMins < 1 ||
      patch.autoLockMins > MAX_AUTO_LOCK_MINS
    ) {
      return { success: false, error: "invalid_auto_lock_mins" };
    }
    next.autoLockMins = patch.autoLockMins;
  }

  if (Object.prototype.hasOwnProperty.call(patch, "lockMode") && patch.lockMode !== undefined) {
    if (patch.lockMode !== "master" && patch.lockMode !== "pin") {
      return { success: false, error: "invalid_lock_mode" };
    }
    if (patch.lockMode === "pin") {
      const pinSnap = await getPinStatusSnapshot();
      if (!pinSnap.pinConfigured) {
        return { success: false, error: "pin_not_configured" };
      }
    }
    next.lockMode = patch.lockMode;
  }

  const effectiveAutoLockMins = next.autoLockEnabled ? next.autoLockMins : 0;
  if (chrome.storage?.local) {
    await chrome.storage.local.set({
      extSettings: next,
      autoLockMins: effectiveAutoLockMins
    });
  }

  lastAutoLockRefreshAt = 0;
  lastAutoLockRefreshMins = null;

  const pinSnap = await getPinStatusSnapshot();
  const autoLockChanged =
    Object.prototype.hasOwnProperty.call(patch, "autoLockEnabled") ||
    Object.prototype.hasOwnProperty.call(patch, "autoLockMins");
  if (pinSnap.isUnlocked && autoLockChanged) {
    await refreshAutoLock(effectiveAutoLockMins);
  }

  return {
    success: true,
    settings: next,
    pinConfigured: pinSnap.pinConfigured,
    pinUnlockAvailable: pinSnap.pinUnlockAvailable
  };
}

async function getAutoLockMins() {
  const settings = await getExtSettings();
  return settings.autoLockEnabled ? settings.autoLockMins : 0;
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

function scheduleAutoLockAlarm(mins) {
  if (mins > 0) {
    try {
      chrome.alarms?.create?.(AUTO_LOCK_ALARM_NAME, { delayInMinutes: mins });
    } catch (e) {
      // Ignore in restricted contexts
    }
  } else {
    clearAutoLockAlarm();
  }
}

async function refreshAutoLock(minsOverride) {
  const mins = minsOverride !== undefined ? minsOverride : await getAutoLockMins();
  const now = Date.now();
  if (
    lastAutoLockRefreshAt > 0 &&
    now - lastAutoLockRefreshAt < AUTO_LOCK_REFRESH_THROTTLE_MS &&
    lastAutoLockRefreshMins === mins &&
    inMemoryAutoLockDeadline !== null
  ) {
    return inMemoryAutoLockDeadline;
  }

  const deadline = mins > 0 ? now + mins * 60_000 : 0;
  inMemoryAutoLockDeadline = deadline;
  lastAutoLockRefreshAt = now;
  lastAutoLockRefreshMins = mins;
  await sessionSet({ autoLockDeadline: deadline });
  scheduleAutoLockAlarm(mins);
  return deadline;
}

function wipeInMemorySessionState({ preservePendingFlows = false } = {}) {
  extensionSessionToken = null;
  inMemoryVault = null;
  inMemoryKey = null;
  inMemoryEnvelope = null;
  inMemoryEtag = null;
  inMemoryAutoLockDeadline = null;
  inMemoryUsername = "";
  inMemoryAccountId = null;
  lastAutoLockRefreshAt = 0;
  lastAutoLockRefreshMins = null;
  if (!preservePendingFlows) {
    unlockPopupWindowId = null;
  }
  wipeInMemoryRecoveryContext();
  clearAutoLockAlarm();
}

async function canPreservePinSession(reason, { preservePendingFlows = false, keepPin = true, clearPin = false } = {}) {
  if (preservePendingFlows || clearPin || keepPin === false) return false;
  if (reason !== "locked" && reason !== "auto_locked") return false;
  const [settings, sess] = await Promise.all([
    getExtSettings(),
    sessionGet(["pinWrappedKey", "pinSalt", "pinIv", "encryptedEnvelope"])
  ]);
  return Boolean(
    settings.lockMode === "pin" &&
    sess.pinWrappedKey &&
    sess.pinSalt &&
    sess.pinIv &&
    sess.encryptedEnvelope
  );
}

async function clearSessionSecrets(
  reason = "locked",
  { preservePendingFlows = false, keepPin = true, clearPin = false, preservePinOverride = null } = {}
) {
  wipeInMemorySessionState({ preservePendingFlows });

  const preservePin = preservePinOverride !== null
    ? Boolean(preservePinOverride)
    : await canPreservePinSession(reason, { preservePendingFlows, keepPin, clearPin });
  if (preservePin) {
    await sessionRemove(["vaultKeyB64", "autoLockDeadline", "lastLockReason", "pendingLoginSaves", "pendingUnlockTab"]);
    await sessionSet(
      reason === "auto_locked"
        ? { lockState: "auto_locked", lastLockReason: "auto_locked" }
        : { lockState: "locked" }
    );
    setLockBadge(true);
    return;
  }

  const keysToRemove = preservePendingFlows
    ? [...VAULT_SESSION_SECRET_KEYS, ...PIN_SESSION_KEYS]
    : SESSION_SECRET_KEYS;
  await sessionRemove(keysToRemove);

  if (reason === "auto_locked" || reason === "key_rotated") {
    await sessionSet({
      lockState: reason === "auto_locked" ? "auto_locked" : "locked",
      lastLockReason: reason
    });
  }
  setLockBadge(true);
}

async function performLock({ reason = "locked", notifyServer = true, keepPin = true, clearPin = false } = {}) {
  const preservePin = await canPreservePinSession(reason, { keepPin, clearPin });
  let lockRequest = null;
  if (notifyServer && !preservePin) {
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

  await clearSessionSecrets(reason, { keepPin, clearPin, preservePinOverride: preservePin });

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
  username,
  accountId,
  preservePin = false
}) {
  lastAutoLockRefreshAt = 0;
  lastAutoLockRefreshMins = null;

  inMemoryVault = vault;
  inMemoryKey = key;
  inMemoryEnvelope = envelope;
  inMemoryEtag = etag || null;
  extensionSessionToken = token || null;
  inMemoryUsername = username || "";
  inMemoryAccountId = accountId || null;

  const mins = await getAutoLockMins();
  const now = Date.now();
  const deadline = mins > 0 ? now + mins * 60_000 : 0;
  inMemoryAutoLockDeadline = deadline;

  const sessionPayload = {
    vaultKeyB64: rawKeyB64,
    encryptedEnvelope: envelope,
    vaultEtag: etag || null,
    autoLockDeadline: deadline,
    lockState: "unlocked",
    lastUsername: inMemoryUsername,
    vaultAccountId: inMemoryAccountId
  };
  if (token) {
    sessionPayload.vaultSessionToken = token;
  }
  if (preservePin) {
    sessionPayload.pinAttempts = 0;
  }

  const keysToRemove = preservePin
    ? ["lastLockReason", "vaultSessionToken"]
    : ["lastLockReason", "vaultSessionToken", ...PIN_SESSION_KEYS];
  await sessionRemove(keysToRemove);
  await sessionSet(sessionPayload);

  scheduleAutoLockAlarm(mins);
  lastAutoLockRefreshAt = now;
  lastAutoLockRefreshMins = mins;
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
      username: inMemoryUsername,
      accountId: inMemoryAccountId
    };
  }

  const data = await sessionGet([
    "vaultKeyB64",
    "encryptedEnvelope",
    "vaultEtag",
    "vaultSessionToken",
    "autoLockDeadline",
    "lockState",
    "lastUsername",
    "vaultAccountId"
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
  inMemoryAccountId = data.vaultAccountId || null;

  if (refreshTimer) {
    await refreshAutoLock();
  }

  return {
    vault: inMemoryVault,
    key: inMemoryKey,
    envelope: inMemoryEnvelope,
    etag: inMemoryEtag,
    username: inMemoryUsername,
    accountId: inMemoryAccountId
  };
}

// Startup & Alarm Lifecycle Listeners
if (chrome.runtime?.onStartup?.addListener) {
  chrome.runtime.onStartup.addListener(() => {
    clearSessionSecrets("locked", { clearPin: true }).catch(() => {});
  });
}

if (chrome.alarms?.onAlarm?.addListener) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === AUTO_LOCK_ALARM_NAME) {
      performLock({ reason: "auto_locked", notifyServer: true }).catch(() => {});
    }
  });
}

if (chrome.tabs?.onRemoved?.addListener) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    wipePendingLoginSaveForTab(tabId).catch(() => {});
  });
}

if (chrome.tabs?.onUpdated?.addListener) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo || changeInfo.status !== "complete") return;
    handleTabNavigationComplete(tabId, tab).catch(() => {});
  });
}

if (chrome.windows?.onRemoved?.addListener) {
  chrome.windows.onRemoved.addListener((winId) => {
    if (unlockPopupWindowId === winId) {
      unlockPopupWindowId = null;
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
    let formatted = String(urlStr).trim();
    if (!formatted) return "";
    const isHostPort = /^[a-zA-Z0-9.-]+:\d+(\/|$)/.test(formatted);
    if (!isHostPort && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(formatted)) {
      if (!/^https?:\/\//i.test(formatted)) return "";
    } else {
      formatted = "https://" + formatted;
    }
    const parsed = new URL(formatted);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return parsed.hostname.toLowerCase();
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

function unsupportedZkResponse(serverUrl) {
  return {
    success: false,
    unsupported_zk_server: true,
    serverUrl,
    error: "This server does not support Zero-Knowledge E2EE endpoints (/api/auth/zk/*). Upgrade the backend or switch servers."
  };
}

function getTabById(tabId) {
  return new Promise((resolve) => {
    if (!chrome.tabs?.get) return resolve(null);
    let settled = false;
    const done = (tab) => {
      if (settled) return;
      settled = true;
      resolve(tab || null);
    };
    try {
      const ret = chrome.tabs.get(tabId, (tab) => {
        if (chrome.runtime?.lastError) return done(null);
        done(tab);
      });
      if (ret && typeof ret.then === "function") {
        ret.then(done, () => done(null));
      }
    } catch (_) {
      done(null);
    }
  });
}

function getActiveTabInCurrentWindow() {
  return new Promise((resolve, reject) => {
    if (!chrome.tabs?.query) return reject(new Error("Tab query API unavailable"));
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime?.lastError) {
        return reject(new Error(chrome.runtime.lastError.message || "Failed to query active tab"));
      }
      resolve(tabs?.[0] || null);
    });
  });
}

function resolveVerifiedTabContext(sender, requestedHost = "") {
  if (sender?.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) {
    return { ok: false, error: "External extension sender rejected" };
  }
  const tabId = sender?.tab?.id;
  if (tabId === undefined || tabId === null || typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) {
    return { ok: false, error: "Missing sender tab id" };
  }
  const resolved = resolveVerifiedSenderHost(sender, requestedHost);
  if (!resolved.ok) return resolved;
  if (resolved.isExtensionInternal) {
    return { ok: false, error: "Tab page sender required" };
  }
  let tabUrl;
  try {
    tabUrl = new URL(sender.tab.url);
  } catch (_) {
    return { ok: false, error: "Invalid tab URL" };
  }
  if (tabUrl.protocol !== "http:" && tabUrl.protocol !== "https:") {
    return { ok: false, error: "Unsupported tab protocol" };
  }
  return {
    ok: true,
    tabId,
    windowId: sender.tab.windowId,
    origin: tabUrl.origin,
    host: resolved.host,
    tabUrl: tabUrl.href
  };
}

async function readPendingLoginSaves() {
  const data = await sessionGet("pendingLoginSaves");
  const rawMap = data?.pendingLoginSaves && typeof data.pendingLoginSaves === "object"
    ? data.pendingLoginSaves
    : {};
  const now = Date.now();
  const cleanMap = {};
  let pruned = false;
  for (const [k, entry] of Object.entries(rawMap)) {
    if (
      entry &&
      typeof entry === "object" &&
      typeof entry.origin === "string" &&
      typeof entry.password === "string" &&
      Number(entry.expiresAt) > now
    ) {
      cleanMap[k] = entry;
    } else {
      pruned = true;
    }
  }
  if (pruned) {
    await writePendingLoginSaves(cleanMap);
  }
  return cleanMap;
}

async function writePendingLoginSaves(map) {
  if (!map || Object.keys(map).length === 0) {
    await sessionRemove(["pendingLoginSaves"]);
  } else {
    await sessionSet({ pendingLoginSaves: map });
  }
}

async function wipePendingLoginSaveForTab(tabId) {
  const key = String(tabId);
  const map = await readPendingLoginSaves();
  if (Object.prototype.hasOwnProperty.call(map, key)) {
    delete map[key];
    await writePendingLoginSaves(map);
  }
}

async function handleTabNavigationComplete(tabId, tab) {
  const map = await readPendingLoginSaves();
  const entry = map[String(tabId)];
  if (!entry) return;
  let currentOrigin = "";
  try {
    currentOrigin = tab?.url ? new URL(tab.url).origin : "";
  } catch (_) {
    currentOrigin = "";
  }
  if (!currentOrigin || currentOrigin !== entry.origin) return;
  if (typeof chrome.tabs?.sendMessage === "function") {
    try {
      chrome.tabs.sendMessage(tabId, { action: "checkPendingLoginSave" }, () => {
        void chrome.runtime?.lastError;
      });
    } catch (_) {}
  }
}

async function readNeverSaveOriginsMap() {
  if (!chrome.storage?.local) return {};
  try {
    const data = await chrome.storage.local.get("neverSaveOrigins");
    const raw = data?.neverSaveOrigins;
    return raw && typeof raw === "object" && !Array.isArray(raw) ? { ...raw } : {};
  } catch (_) {
    return {};
  }
}

function sortedNeverSaveOrigins(map) {
  return Object.keys(map).filter(k => map[k] === true).sort();
}

async function isNeverSaveOrigin(origin) {
  if (!origin) return false;
  const map = await readNeverSaveOriginsMap();
  return map[origin] === true;
}

async function markNeverSaveOrigin(origin) {
  if (!origin || !chrome.storage?.local) return;
  const existing = await readNeverSaveOriginsMap();
  existing[origin] = true;
  await chrome.storage.local.set({ neverSaveOrigins: existing });
}

async function derivePinWrappingKey(pin, salt, usage) {
  const pinBytes = new TextEncoder().encode(pin);
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      pinBytes,
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: PIN_PBKDF2_ITERATIONS, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      [usage]
    );
  } finally {
    zeroBytesArray(pinBytes);
  }
}

async function handleSetPinLock(request) {
  try {
    await ensureUnlockedSession({ refreshTimer: false });
  } catch (err) {
    return { success: false, locked: true, error: err?.message || "Vault is locked" };
  }
  const pin = request?.pin;
  if (typeof pin !== "string" || !PIN_PATTERN.test(pin)) {
    return { success: false, error: "invalid_pin_format" };
  }
  const { vaultKeyB64 } = await sessionGet(["vaultKeyB64"]);
  if (!vaultKeyB64) {
    return { success: false, error: "Vault is locked" };
  }
  // The server ends sign-ins from before 2FA was turned on. Such a session must not leave a PIN behind.
  const answer = await fetchWithTimeout(`${await getServerUrl()}/api/vault/blob`, { headers: await getAuthHeaders() });
  if (answer.status === 401) {
    await clearSessionSecrets("session_expired", { clearPin: true });
    return { success: false, locked: true, error: "Vault session expired. Please unlock again." };
  }
  if (!answer.ok) {
    return { success: false, error: "The server could not confirm this session. Try again." };
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await derivePinWrappingKey(pin, salt, "encrypt");
  const keyBytes = new TextEncoder().encode(vaultKeyB64);
  let wrappedBuf;
  try {
    wrappedBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      wrapKey,
      keyBytes
    );
  } finally {
    zeroBytesArray(keyBytes);
  }

  await sessionSet({
    pinWrappedKey: Au1Crypto.bytesToBase64(new Uint8Array(wrappedBuf)),
    pinSalt: Au1Crypto.bytesToBase64(salt),
    pinIv: Au1Crypto.bytesToBase64(iv),
    pinAttempts: 0,
    pinMaxAttempts: DEFAULT_PIN_MAX_ATTEMPTS
  });

  const updated = await setExtSettings({ lockMode: "pin" });
  if (!updated.success) {
    return updated;
  }
  return {
    success: true,
    settings: updated.settings,
    pinConfigured: true,
    pinUnlockAvailable: false
  };
}

async function handleClearPinLock() {
  await sessionRemove(PIN_SESSION_KEYS);
  const updated = await setExtSettings({ lockMode: "master" });
  if (!updated.success) {
    return updated;
  }
  return {
    success: true,
    settings: updated.settings,
    pinConfigured: false,
    pinUnlockAvailable: false
  };
}

async function handleUnlockWithPin(request) {
  const data = await sessionGet([
    ...PIN_SESSION_KEYS,
    "encryptedEnvelope",
    "vaultEtag",
    "vaultSessionToken",
    "vaultAccountId",
    "lastUsername"
  ]);
  if (!data.pinWrappedKey || !data.pinSalt || !data.pinIv || !data.encryptedEnvelope) {
    return { success: false, error: "pin_not_available" };
  }

  const rawMax = Number(data.pinMaxAttempts);
  const maxAttempts = Number.isInteger(rawMax) && rawMax > 0 ? rawMax : DEFAULT_PIN_MAX_ATTEMPTS;
  const rawAttempts = Number(data.pinAttempts);
  const currentAttempts = Number.isInteger(rawAttempts) && rawAttempts >= 0 ? rawAttempts : 0;

  if (currentAttempts >= maxAttempts) {
    await performLock({ reason: "locked", notifyServer: true, clearPin: true });
    await setExtSettings({ lockMode: "master" }).catch(() => {});
    return { success: false, error: "pin_locked_out", remainingAttempts: 0 };
  }

  const pin = request?.pin;
  if (typeof pin !== "string" || !PIN_PATTERN.test(pin)) {
    return { success: false, error: "invalid_pin_format" };
  }

  let vaultKeyB64;
  try {
    const salt = Au1Crypto.base64ToBytes(data.pinSalt);
    const iv = Au1Crypto.base64ToBytes(data.pinIv);
    const wrappedBytes = Au1Crypto.base64ToBytes(data.pinWrappedKey);
    const wrapKey = await derivePinWrappingKey(pin, salt, "decrypt");
    const ptBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      wrapKey,
      wrappedBytes
    );
    vaultKeyB64 = new TextDecoder("utf-8", { fatal: true }).decode(ptBuf);
  } catch (_) {
    const nextAttempts = currentAttempts + 1;
    if (nextAttempts >= maxAttempts) {
      await performLock({ reason: "locked", notifyServer: true, clearPin: true });
      await setExtSettings({ lockMode: "master" }).catch(() => {});
      return { success: false, error: "pin_locked_out", remainingAttempts: 0 };
    }
    await sessionSet({ pinAttempts: nextAttempts });
    return {
      success: false,
      error: "invalid_pin",
      remainingAttempts: maxAttempts - nextAttempts
    };
  }

  let key;
  let decrypted;
  try {
    key = await Au1Crypto.importVaultKeyFromB64(vaultKeyB64, false);
    decrypted = await Au1Crypto.decryptVaultEnvelope(data.encryptedEnvelope, key);
  } catch (_) {
    await performLock({ reason: "locked", notifyServer: true, clearPin: true });
    return { success: false, error: "pin_not_available" };
  }

  await commitUnlockedSession({
    vault: decrypted.vault,
    key,
    rawKeyB64: vaultKeyB64,
    envelope: data.encryptedEnvelope,
    etag: data.vaultEtag || null,
    token: data.vaultSessionToken || null,
    username: data.lastUsername || "",
    accountId: data.vaultAccountId || null,
    preservePin: true
  });

  return {
    success: true,
    unlocked: true,
    pinConfigured: true,
    pinUnlockAvailable: false
  };
}

async function broadcastVaultUnlockedToTabs() {
  const notifiedTabIds = new Set();
  if (typeof chrome.tabs?.query !== "function" || typeof chrome.tabs?.sendMessage !== "function") {
    return notifiedTabIds;
  }
  const sendToTabs = (tabs) => {
    if (!Array.isArray(tabs)) return;
    for (const tab of tabs) {
      if (!tab?.id || typeof tab.url !== "string" || !/^https?:\/\//i.test(tab.url)) continue;
      if (notifiedTabIds.has(tab.id)) continue;
      notifiedTabIds.add(tab.id);
      try {
        chrome.tabs.sendMessage(tab.id, { action: "vaultUnlocked" }, () => {
          void chrome.runtime?.lastError;
        });
      } catch (_) {}
    }
  };
  try {
    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      const ret = chrome.tabs.query({}, (tabs) => {
        if (!chrome.runtime?.lastError) {
          sendToTabs(tabs);
        }
        done();
      });
      if (ret && typeof ret.then === "function") {
        ret.then((tabs) => {
          sendToTabs(tabs);
          done();
        }, done);
      }
    });
  } catch (_) {}
  return notifiedTabIds;
}

async function buildSafePendingMetadata(entry) {
  const fallbackTitle = entry.host ? entry.host.charAt(0).toUpperCase() + entry.host.slice(1) : "Account";
  try {
    const session = await ensureUnlockedSession({ refreshTimer: false });
    const suggestion = buildLoginSuggestion(
      session.vault?.items,
      { username: entry.username, password: entry.password },
      entry.host
    );
    if (!suggestion) {
      return { alreadySaved: true, locked: false };
    }
    return {
      alreadySaved: false,
      locked: false,
      eligible: true,
      actionType: suggestion.actionType,
      host: entry.host,
      username: entry.username,
      title: suggestion.title
    };
  } catch (_) {
    return {
      alreadySaved: false,
      locked: true,
      eligible: true,
      actionType: "new",
      host: entry.host,
      username: entry.username,
      title: fallbackTitle
    };
  }
}

async function openUnlockPopupForTab(tabCtx) {
  if (tabCtx.windowId === undefined || tabCtx.windowId === null) {
    throw new Error("Missing sender tab windowId");
  }
  const now = Date.now();
  const prevPending = (await sessionGet("pendingUnlockTab"))?.pendingUnlockTab;
  const existingWinId = unlockPopupWindowId || prevPending?.popupWindowId || null;

  const pendingUnlock = {
    tabId: tabCtx.tabId,
    windowId: tabCtx.windowId,
    origin: tabCtx.origin,
    host: tabCtx.host,
    createdAt: now,
    expiresAt: now + PENDING_UNLOCK_TTL_MS,
    popupWindowId: null
  };
  await sessionSet({ pendingUnlockTab: pendingUnlock });

  if (typeof chrome.windows?.update === "function") {
    try { await chrome.windows.update(tabCtx.windowId, { focused: true }); } catch (_) {}
  }

  if (typeof chrome.action?.openPopup === "function") {
    try {
      await chrome.action.openPopup({ windowId: tabCtx.windowId });
      pendingUnlock.launchedVia = "action_popup";
      await sessionSet({ pendingUnlockTab: pendingUnlock });
      return { success: true, launchedVia: "action_popup" };
    } catch (_) {
      // Fallback to single tracked popup window below
    }
  }

  if (existingWinId && typeof chrome.windows?.get === "function") {
    try {
      await chrome.windows.get(existingWinId);
      if (prevPending?.tabId === tabCtx.tabId && typeof chrome.windows?.update === "function") {
        await chrome.windows.update(existingWinId, { focused: true });
        unlockPopupWindowId = existingWinId;
        pendingUnlock.popupWindowId = existingWinId;
        await sessionSet({ pendingUnlockTab: pendingUnlock });
        return { success: true, launchedVia: "popup_window" };
      }
      if (typeof chrome.windows?.remove === "function") {
        await chrome.windows.remove(existingWinId).catch(() => {});
      }
    } catch (_) {
      // Existing popup window no longer open
    }
  }

  if (typeof chrome.windows?.create !== "function") {
    throw new Error("Extension popup launcher is unavailable");
  }

  const relPath = `popup/popup.html?from=dropdown&tabId=${encodeURIComponent(tabCtx.tabId)}`;
  const popupUrl = typeof chrome.runtime?.getURL === "function"
    ? chrome.runtime.getURL(relPath)
    : `chrome-extension://${chrome.runtime.id}/${relPath}`;

  const win = await chrome.windows.create({
    url: popupUrl,
    type: "popup",
    width: 400,
    height: 640,
    focused: true
  });
  if (!win?.id) {
    throw new Error("Failed to open unlock popup window");
  }
  unlockPopupWindowId = win.id;
  pendingUnlock.popupWindowId = win.id;
  await sessionSet({ pendingUnlockTab: pendingUnlock });
  return { success: true, launchedVia: "popup_window" };
}

async function notifyPendingUnlockTab(skipTabIds = null) {
  try {
    const data = await sessionGet(["pendingUnlockTab"]);
    const pending = data?.pendingUnlockTab;
    if (!pending) return;
    await sessionRemove(["pendingUnlockTab"]);
    const popupWinId = pending.popupWindowId || unlockPopupWindowId;
    unlockPopupWindowId = null;

    if (
      pending.expiresAt &&
      Date.now() <= pending.expiresAt &&
      pending.tabId &&
      !skipTabIds?.has(pending.tabId)
    ) {
      let sameOrigin = true;
      if (typeof chrome.tabs?.get === "function") {
        const tab = await getTabById(pending.tabId);
        let tabOrigin = "";
        try {
          tabOrigin = tab?.url ? new URL(tab.url).origin : "";
        } catch (_) {
          tabOrigin = "";
        }
        sameOrigin = Boolean(tabOrigin && tabOrigin === pending.origin);
      }
      if (sameOrigin && typeof chrome.tabs?.sendMessage === "function") {
        try {
          chrome.tabs.sendMessage(pending.tabId, { action: "vaultUnlocked" }, () => {
            void chrome.runtime?.lastError;
          });
        } catch (_) {}
      }
    }

    if (popupWinId && typeof chrome.windows?.remove === "function") {
      try { await chrome.windows.remove(popupWinId); } catch (_) {}
    }
    if (popupWinId && pending.windowId && typeof chrome.windows?.update === "function") {
      try { await chrome.windows.update(pending.windowId, { focused: true }); } catch (_) {}
    }
  } catch (_) {}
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
  const inputUser = String(creds.username || "").trim().toLowerCase();
  const inputPass = String(creds.password || "");
  const getItemUser = (m) => String(m.username || m.user || "").trim().toLowerCase();
  const getItemPass = (m) => (typeof m.password === "string" ? m.password : (typeof m.pass === "string" ? m.pass : ""));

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

  // Never prompt if ANY saved item for this host already holds the exact same credentials.
  const exactAlreadySaved = matches.some((m) => {
    const itemPass = getItemPass(m);
    if (itemPass !== inputPass) return false;
    if (!inputUser) return true;
    return getItemUser(m) === inputUser;
  });
  if (exactAlreadySaved) return null;

  const sameUserMatches = matches.filter((m) => getItemUser(m) === inputUser);
  if (sameUserMatches.length > 0) {
    sameUserMatches.sort((a, b) => Number(b.updated_at || 0) - Number(a.updated_at || 0));
    const target = sameUserMatches[0];
    return {
      actionType: "update",
      id: target.id,
      host,
      username: creds.username,
      password: creds.password,
      title: target.title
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

async function fetchBlobAndDecrypt({ serverUrl, token, password, username, accountId = null }) {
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

  let resolvedAccountId = accountId || blobData.account_id || null;
  if (!resolvedAccountId && token) {
    try {
      const stRes = await fetchWithTimeout(`${serverUrl}/api/vault/status`, { headers });
      if (stRes.ok) {
        const stData = await readJsonSafe(stRes);
        if (stData?.account_id) resolvedAccountId = stData.account_id;
      }
    } catch (_) {}
  }

  await commitUnlockedSession({
    vault: decrypted.vault,
    key: decrypted.key,
    rawKeyB64: decrypted.rawKeyB64,
    envelope: blobData.envelope,
    etag: blobData.etag || null,
    token: token || null,
    username: username || "",
    accountId: resolvedAccountId
  });

  return {
    success: true,
    unlocked: true,
    data: {
      unlocked: true,
      username: username || "",
      account_id: resolvedAccountId || undefined,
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
  if (password.length < 12) {
    throw new Error("Master password must be at least 12 characters");
  }
  if (request.confirmPassword !== undefined && request.confirmPassword !== password) {
    throw new Error("Passwords do not match");
  }

  let parsedRecovery = null;
  if (typeof request.recoveryKeyString === "string" && request.recoveryKeyString.trim()) {
    parsedRecovery = await Au1Crypto.parseRecoveryKeyString(request.recoveryKeyString.trim());
  }

  try {
    const iterations = Au1Crypto.DEFAULT_KDF_ITERATIONS;
    const authSaltB64 = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
    const authProofB64 = await Au1Crypto.deriveAuthProofBase64(password, authSaltB64, iterations);
    const created = await Au1Crypto.createEmptyEncryptedVault(password, iterations);

    const regPayload = {
      username,
      auth_salt_base64: authSaltB64,
      auth_proof_base64: authProofB64,
      kdf_iterations: iterations,
      envelope: created.envelope
    };

    if (parsedRecovery) {
      const chRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/registration-challenge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username })
      });
      if (chRes.status === 404 || chRes.status === 405) {
        return unsupportedZkResponse(serverUrl);
      }
      const chData = await readJsonSafe(chRes);
      if (!chRes.ok || !chData.account_id || !chData.challenge_id) {
        throw new Error(chData.error || "Failed to initiate recovery registration challenge");
      }
      const wrapper = await Au1Crypto.wrapVaultKeyWithRecovery({
        scalarBytes: parsedRecovery.scalarBytes,
        accountId: chData.account_id,
        generation: 1,
        rawVaultKeyB64: created.rawKeyB64
      });
      regPayload.account_id = chData.account_id;
      regPayload.registration_challenge_id = chData.challenge_id;
      regPayload.recovery_public_key_base64url = parsedRecovery.publicKeyB64u;
      regPayload.recovery_wrapper = wrapper;
    }

    const res = await fetchWithTimeout(`${serverUrl}/api/auth/zk/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(regPayload)
    });
    if (res.status === 404 || res.status === 405) {
      return unsupportedZkResponse(serverUrl);
    }
    const data = await readJsonSafe(res);
    if (res.status === 409 && (data.code === "username_taken" || /already taken|already exists/i.test(data.error || ""))) {
      return {
        success: false,
        status: 409,
        code: "username_taken",
        username_taken: true,
        username,
        error: data.error || `Username '${username}' is already taken`,
        serverUrl
      };
    }
    if (!res.ok || data.error) {
      throw new Error(data.error || "Account registration failed");
    }

    const token = data.token || data.session_token;
    if (!token) {
      throw new Error("Server did not return a session token");
    }

    wipeInMemoryRecoveryContext();
    await commitUnlockedSession({
      vault: created.vault,
      key: created.key,
      rawKeyB64: created.rawKeyB64,
      envelope: created.envelope,
      etag: data.etag || null,
      token,
      username: data.username || username,
      accountId: data.account_id || regPayload.account_id || null
    });

    return {
      success: true,
      unlocked: true,
      data: {
        unlocked: true,
        username: data.username || username,
        account_id: data.account_id || regPayload.account_id || undefined,
        item_count: 0
      },
      serverUrl
    };
  } finally {
    zeroBytesArray(parsedRecovery?.scalarBytes);
  }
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
    if (statusRes.status === 404 || statusRes.status === 405) {
      return unsupportedZkResponse(serverUrl);
    }
    const statusData = await readJsonSafe(statusRes);
    if (!statusRes.ok) {
      throw new Error(statusData.error || "Local vault server unavailable");
    }
    if (statusData.user_count === 0 || statusData.mode === "single_user") {
      if (statusData.exists === false) {
        throw new Error("No local vault initialized yet. Create an account or initialize the local vault first.");
      }
      const lsRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/local-session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}"
      });
      if (lsRes.status === 404 || lsRes.status === 405) {
        return unsupportedZkResponse(serverUrl);
      }
      const lsData = await readJsonSafe(lsRes);
      const localToken = lsData.token || lsData.session_token;
      if (!lsRes.ok || !localToken) {
        throw new Error(lsData.error || "Failed to establish local single-user session");
      }
      return await fetchBlobAndDecrypt({
        serverUrl,
        token: localToken,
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
  if (preRes.status === 404 || preRes.status === 405) {
    return unsupportedZkResponse(serverUrl);
  }
  const preData = await readJsonSafe(preRes);
  if (!preRes.ok || preData.error) {
    throw new Error(preData.error || "Pre-login failed");
  }

  if (preData.mode === "legacy_upgrade_required") {
    return {
      success: false,
      legacy_upgrade_required: true,
      mode: "legacy_upgrade_required",
      error: "This account hasn't enabled Zero-Knowledge extension auth yet. Use Migrate Legacy Vault on the Web Vault to migrate offline, then unlock here.",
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
  if (loginRes.status === 404 || loginRes.status === 405) {
    return unsupportedZkResponse(serverUrl);
  }
  const loginData = await readJsonSafe(loginRes);
  if (!loginRes.ok || loginData.error) {
    throw new Error(loginData.error || "Incorrect master password or username");
  }

  if (loginData.requires_2fa) {
    await clearSessionSecrets("locked", { preservePendingFlows: true, clearPin: true });
    return {
      success: true,
      requires_2fa: true,
      temp_token: loginData.temp_token,
      username: loginData.username || rawUsername,
      account_id: loginData.account_id || null,
      serverUrl
    };
  }

  const token = loginData.token || loginData.session_token;
  if (!token) {
    throw new Error("Server did not return a session token");
  }

  wipeInMemoryRecoveryContext();
  return await fetchBlobAndDecrypt({
    serverUrl,
    token,
    password,
    username: loginData.username || rawUsername,
    accountId: loginData.account_id || null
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

  wipeInMemoryRecoveryContext();
  return await fetchBlobAndDecrypt({
    serverUrl,
    token,
    password,
    username: data.username || username,
    accountId: data.account_id || request.account_id || null
  });
}

async function resolveActiveAccountId(serverUrl, session) {
  if (session?.accountId) return session.accountId;
  const stRes = await fetchWithTimeout(`${serverUrl}/api/vault/status`, {
    headers: await getAuthHeaders()
  });
  const stData = await readJsonSafe(stRes);
  if (stRes.ok && stData?.account_id) {
    inMemoryAccountId = stData.account_id;
    await sessionSet({ vaultAccountId: stData.account_id });
    return stData.account_id;
  }
  return null;
}

async function handleGetRecoveryState(serverUrl) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  if (!accountId) {
    return { success: true, unsupported: true, state: null, twofa_enabled: false };
  }
  const headers = await getAuthHeaders();
  const [stRes, tfaRes] = await Promise.all([
    fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, { headers }),
    fetchWithTimeout(`${serverUrl}/api/auth/2fa/status`, { headers }).catch(() => null)
  ]);
  if (stRes.status === 401) {
    await clearSessionSecrets("session_expired", { clearPin: true });
    throw new Error("Vault session expired. Please unlock again.");
  }
  const stData = await readJsonSafe(stRes);
  if (!stRes.ok || !stData.success) {
    throw new Error(stData.error || "Failed to fetch recovery state");
  }
  const tfaData = tfaRes && tfaRes.ok ? await readJsonSafe(tfaRes) : {};
  return {
    success: true,
    state: stData,
    twofa_enabled: Boolean(tfaData?.enabled)
  };
}

async function handleRecoveryStateError(res, errMsg) {
  if (res.status === 401) {
    try {
      const serverUrl = await getServerUrl();
      const session = await ensureUnlockedSession({ refreshTimer: false });
      const aid = session?.accountId;
      if (aid) {
        const probe = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(aid)}`, {
          headers: await getAuthHeaders()
        });
        if (probe.ok) {
          throw new Error("Step-up security requires signing in within the last 5 minutes. Please lock and unlock again.");
        }
      }
    } catch (inner) {
      if (inner.message.includes("Step-up security")) throw inner;
    }
    await clearSessionSecrets("session_expired", { clearPin: true });
    throw new Error("Vault session expired. Please unlock again.");
  }
  throw new Error(errMsg || "Recovery operation failed");
}

async function handleEnrollRecovery(serverUrl, request) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  const { vaultKeyB64 } = await sessionGet(["vaultKeyB64"]);
  if (!accountId || !vaultKeyB64) throw new Error("Recovery enrollment unavailable for this vault");
  const parsed = await Au1Crypto.parseRecoveryKeyString(request.recoveryKeyString);
  try {
    const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
      headers: await getAuthHeaders()
    });
    const stData = await readJsonSafe(stRes);
    if (!stRes.ok || !stData.success) {
      await handleRecoveryStateError(stRes, stData.error);
    }
    const wrapper = await Au1Crypto.wrapVaultKeyWithRecovery({
      scalarBytes: parsed.scalarBytes,
      accountId,
      generation: (Number(stData.recovery_generation) || 0) + 1,
      rawVaultKeyB64: vaultKeyB64
    });
    const putRes = await fetchWithTimeout(`${serverUrl}/api/recovery/enrollment`, {
      method: "PUT",
      headers: await getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        account_id: accountId,
        expected_version: stData.account_version,
        expected_etag: stData.account_etag,
        recovery_public_key_base64url: parsed.publicKeyB64u,
        recovery_wrapper: wrapper
      })
    });
    const putData = await readJsonSafe(putRes);
    if (!putRes.ok || !putData.success) {
      await handleRecoveryStateError(putRes, putData.error || "Failed to enroll recovery key");
    }
    return { success: true, state: putData };
  } finally {
    zeroBytesArray(parsed.scalarBytes);
  }
}

async function handleRotateRecovery(serverUrl, request) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  const { vaultKeyB64 } = await sessionGet(["vaultKeyB64"]);
  if (!accountId || !vaultKeyB64) throw new Error("Recovery rotation unavailable");
  const parsed = await Au1Crypto.parseRecoveryKeyString(request.recoveryKeyString);
  try {
    const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
      headers: await getAuthHeaders()
    });
    const stData = await readJsonSafe(stRes);
    if (!stRes.ok || !stData.success) {
      await handleRecoveryStateError(stRes, stData.error);
    }
    const chRes = await fetchWithTimeout(`${serverUrl}/api/recovery/challenge`, {
      method: "POST",
      headers: await getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        account_id: accountId,
        purpose: "recovery_rotate",
        expected_version: stData.account_version,
        expected_etag: stData.account_etag,
        expected_generation: stData.recovery_generation
      })
    });
    const chData = await readJsonSafe(chRes);
    if (!chRes.ok || !chData.challenge_id || !chData.message_base64url) {
      await handleRecoveryStateError(chRes, chData.error || "Failed to create rotation challenge");
    }
    const sigB64u = await Au1Crypto.signChallengeBase64Url(parsed.privateKey, chData.message_base64url);
    const newGen = Number(stData.recovery_generation) + 1;
    const newWrapper = await Au1Crypto.wrapVaultKeyWithRecovery({
      scalarBytes: parsed.scalarBytes,
      accountId,
      generation: newGen,
      rawVaultKeyB64: vaultKeyB64
    });
    const rotRes = await fetchWithTimeout(`${serverUrl}/api/recovery/rotate`, {
      method: "POST",
      headers: await getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        account_id: accountId,
        expected_version: chData.account_version,
        expected_etag: chData.account_etag,
        challenge_id: chData.challenge_id,
        signature_base64url: sigB64u,
        new_recovery_public_key_base64url: parsed.publicKeyB64u,
        new_recovery_wrapper: newWrapper
      })
    });
    const rotData = await readJsonSafe(rotRes);
    if (!rotRes.ok || !rotData.success) {
      await handleRecoveryStateError(rotRes, rotData.error || "Failed to rotate recovery key");
    }
    return { success: true, state: rotData };
  } finally {
    zeroBytesArray(parsed.scalarBytes);
  }
}

async function handleRevokeRecovery(serverUrl) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  if (!accountId) throw new Error("Recovery revocation unavailable");
  const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
    headers: await getAuthHeaders()
  });
  const stData = await readJsonSafe(stRes);
  if (!stRes.ok || !stData.success) {
    await handleRecoveryStateError(stRes, stData.error);
  }
  const revRes = await fetchWithTimeout(`${serverUrl}/api/recovery/revoke`, {
    method: "POST",
    headers: await getAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      account_id: accountId,
      expected_version: stData.account_version,
      expected_etag: stData.account_etag
    })
  });
  const revData = await readJsonSafe(revRes);
  if (!revRes.ok || !revData.success) {
    await handleRecoveryStateError(revRes, revData.error || "Failed to revoke recovery key");
  }
  return { success: true, state: revData };
}

async function handleStageBackupCodes(serverUrl) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  if (!accountId) throw new Error("Backup codes require an authenticated ZK account");
  const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
    headers: await getAuthHeaders()
  });
  const stData = await readJsonSafe(stRes);
  if (!stRes.ok || !stData.success) {
    await handleRecoveryStateError(stRes, stData.error);
  }
  const generated = await Au1Crypto.generateBackupCodeSet(10);
  const stageRes = await fetchWithTimeout(`${serverUrl}/api/backup-codes/stage`, {
    method: "POST",
    headers: await getAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      account_id: accountId,
      expected_version: stData.account_version,
      expected_etag: stData.account_etag,
      set_id: generated.setId,
      codes: generated.codes.map(c => ({ code_id: c.codeId, public_key_base64url: c.publicKeyB64u }))
    })
  });
  const stageData = await readJsonSafe(stageRes);
  if (!stageRes.ok || !stageData.success) {
    await handleRecoveryStateError(stageRes, stageData.error || "Failed to stage backup codes");
  }
  return {
    success: true,
    set_id: generated.setId,
    codes: generated.codes.map(c => ({ codeId: c.codeId, codeString: c.codeString })),
    state: stageData
  };
}

async function handleActivateBackupCodes(serverUrl, request) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  if (!accountId) throw new Error("Backup code activation unavailable");
  const setId = typeof request.setId === "string" ? request.setId : "";
  const parsed = await Au1Crypto.parseBackupCodeString(request.backupCodeString);
  try {
    const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
      headers: await getAuthHeaders()
    });
    const stData = await readJsonSafe(stRes);
    if (!stRes.ok || !stData.success) {
      await handleRecoveryStateError(stRes, stData.error);
    }
    const chRes = await fetchWithTimeout(`${serverUrl}/api/recovery/challenge`, {
      method: "POST",
      headers: await getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        account_id: accountId,
        purpose: "backup_activate",
        expected_version: stData.account_version,
        expected_etag: stData.account_etag,
        set_id: setId,
        code_id: parsed.codeId
      })
    });
    const chData = await readJsonSafe(chRes);
    if (!chRes.ok || !chData.challenge_id || !chData.message_base64url) {
      await handleRecoveryStateError(chRes, chData.error || "Failed to create backup activation challenge");
    }
    const sigB64u = await Au1Crypto.signChallengeBase64Url(parsed.privateKey, chData.message_base64url);
    const actRes = await fetchWithTimeout(`${serverUrl}/api/backup-codes/activate`, {
      method: "POST",
      headers: await getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        account_id: accountId,
        expected_version: chData.account_version,
        expected_etag: chData.account_etag,
        set_id: setId,
        code_id: parsed.codeId,
        challenge_id: chData.challenge_id,
        signature_base64url: sigB64u
      })
    });
    const actData = await readJsonSafe(actRes);
    if (!actRes.ok || !actData.success) {
      await handleRecoveryStateError(actRes, actData.error || "Failed to activate backup codes");
    }
    return { success: true, state: actData };
  } finally {
    zeroBytesArray(parsed.scalarBytes);
  }
}

async function handleCancelBackupCodes(serverUrl, request) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const accountId = await resolveActiveAccountId(serverUrl, session);
  const setId = typeof request.setId === "string" ? request.setId : "";
  if (!accountId || !setId) return { success: true };
  const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
    headers: await getAuthHeaders()
  });
  const stData = await readJsonSafe(stRes);
  if (!stRes.ok || !stData.success) {
    return { success: false };
  }
  const canRes = await fetchWithTimeout(`${serverUrl}/api/backup-codes/cancel`, {
    method: "POST",
    headers: await getAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      account_id: accountId,
      expected_version: stData.account_version,
      expected_etag: stData.account_etag,
      set_id: setId
    })
  });
  const canData = await readJsonSafe(canRes);
  return { success: Boolean(canRes.ok && canData.success), state: canData };
}

async function handleUseBackupCodeAndDecrypt(serverUrl, request) {
  const tempToken = typeof request.temp_token === "string" ? request.temp_token.trim() : "";
  const accountId = typeof request.account_id === "string" ? request.account_id.trim() : "";
  const backupCode = typeof request.backup_code === "string" ? request.backup_code.trim() : "";
  const password = typeof request.password === "string" ? request.password : "";
  const username = typeof request.username === "string" ? request.username.trim() : "";
  if (!tempToken || !accountId) {
    throw new Error("2FA backup session expired. Please sign in again.");
  }
  if (!password) {
    throw new Error("Master password is required to decrypt vault locally");
  }
  const parsed = await Au1Crypto.parseBackupCodeString(backupCode);
  try {
    const pendingHeaders = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${tempToken}`,
      "X-Vault-Token": tempToken
    };
    const stRes = await fetchWithTimeout(`${serverUrl}/api/recovery/state?account_id=${encodeURIComponent(accountId)}`, {
      headers: pendingHeaders
    });
    const stData = await readJsonSafe(stRes);
    if (!stRes.ok || !stData.success) {
      throw new Error(stData.error || "2FA backup verification failed");
    }
    const chRes = await fetchWithTimeout(`${serverUrl}/api/recovery/challenge`, {
      method: "POST",
      headers: pendingHeaders,
      body: JSON.stringify({
        account_id: stData.account_id,
        purpose: "backup_use",
        expected_version: stData.account_version,
        expected_etag: stData.account_etag,
        code_id: parsed.codeId
      })
    });
    const chData = await readJsonSafe(chRes);
    if (!chRes.ok || !chData.challenge_id || !chData.message_base64url) {
      throw new Error(chData.error || "Invalid or unused backup code required");
    }
    const sigB64u = await Au1Crypto.signChallengeBase64Url(parsed.privateKey, chData.message_base64url);
    const useRes = await fetchWithTimeout(`${serverUrl}/api/backup-codes/use`, {
      method: "POST",
      headers: pendingHeaders,
      body: JSON.stringify({
        account_id: stData.account_id,
        expected_version: chData.account_version,
        expected_etag: chData.account_etag,
        code_id: parsed.codeId,
        challenge_id: chData.challenge_id,
        signature_base64url: sigB64u
      })
    });
    const useData = await readJsonSafe(useRes);
    if (!useRes.ok || (!useData.token && !useData.session_token)) {
      throw new Error(useData.error || "Invalid backup code");
    }
    const token = useData.token || useData.session_token;
    wipeInMemoryRecoveryContext();
    const unlocked = await fetchBlobAndDecrypt({
      serverUrl,
      token,
      password,
      username: useData.username || username,
      accountId: useData.account_id || accountId
    });
    unlocked.remaining_count = useData.remaining_count;
    return unlocked;
  } finally {
    zeroBytesArray(parsed.scalarBytes);
  }
}

async function handleStartRecoveryRestore(serverUrl, request) {
  const username = typeof request.username === "string" ? request.username.trim() : "";
  const rawKey = typeof request.recoveryKeyString === "string" ? request.recoveryKeyString.trim() : "";
  if (!USERNAME_PATTERN.test(username)) {
    throw new Error("Please enter a valid username");
  }
  const parsed = await Au1Crypto.parseRecoveryKeyString(rawKey);
  try {
    wipeInMemoryRecoveryContext();
    const chRes = await fetchWithTimeout(`${serverUrl}/api/recovery/challenge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, purpose: "recovery" })
    });
    const chData = await readJsonSafe(chRes);
    if (!chRes.ok || !chData.account_id || !chData.challenge_id || !chData.message_base64url) {
      throw new Error(chData.error || "Unable to verify recovery key");
    }
    const sigB64u = await Au1Crypto.signChallengeBase64Url(parsed.privateKey, chData.message_base64url);
    const verRes = await fetchWithTimeout(`${serverUrl}/api/recovery/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        account_id: chData.account_id,
        challenge_id: chData.challenge_id,
        signature_base64url: sigB64u
      })
    });
    const verData = await readJsonSafe(verRes);
    if (!verRes.ok || !verData.recovery_token) {
      throw new Error(verData.error || "Unable to verify recovery key");
    }
    const recHeaders = {
      Authorization: `Bearer ${verData.recovery_token}`,
      "X-Vault-Token": verData.recovery_token
    };
    const matUrl = `${serverUrl}/api/recovery/material?account_id=${encodeURIComponent(verData.account_id)}&expected_version=${encodeURIComponent(verData.account_version)}&expected_etag=${encodeURIComponent(verData.account_etag)}`;
    const matRes = await fetchWithTimeout(matUrl, { headers: recHeaders });
    const matData = await readJsonSafe(matRes);
    if (!matRes.ok || !matData.envelope || !matData.recovery_wrapper) {
      throw new Error(matData.error || "Failed to retrieve encrypted recovery material");
    }
    const unwrapped = await Au1Crypto.unwrapVaultKeyWithRecovery({
      scalarBytes: parsed.scalarBytes,
      accountId: matData.account_id,
      wrapper: matData.recovery_wrapper
    });
    const decrypted = await Au1Crypto.decryptVaultEnvelope(matData.envelope, unwrapped.vaultKey);
    const replacementKey = await Au1Crypto.generateRecoveryKeyPair();
    inMemoryRecoveryContext = {
      username,
      accountId: matData.account_id,
      recoveryToken: verData.recovery_token,
      recoveryGeneration: matData.recovery_generation,
      accountVersion: matData.account_version,
      accountEtag: matData.account_etag,
      vault: decrypted.vault,
      replacementKey
    };
    return {
      success: true,
      username,
      item_count: Array.isArray(decrypted.vault?.items) ? decrypted.vault.items.length : 0,
      replacementRecoveryKeyString: replacementKey.recoveryKeyString
    };
  } finally {
    zeroBytesArray(parsed.scalarBytes);
  }
}

async function handleCompleteRecoveryRestore(serverUrl, request) {
  if (!inMemoryRecoveryContext) {
    throw new Error("Recovery session expired. Please verify your Recovery Key again.");
  }
  const newPassword = typeof request.newPassword === "string" ? request.newPassword : "";
  const verifyTyped = typeof request.replacementVerifyString === "string"
    ? request.replacementVerifyString.replace(/\s+/g, "")
    : "";
  if (newPassword.length < 12) {
    throw new Error("Master password must be at least 12 characters");
  }
  if (verifyTyped !== inMemoryRecoveryContext.replacementKey.recoveryKeyString) {
    throw new Error("Replacement Recovery Key verification does not match");
  }

  const ctx = inMemoryRecoveryContext;
  const iterations = Au1Crypto.DEFAULT_KDF_ITERATIONS;
  const newAuthSaltB64 = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
  const newAuthProofB64 = await Au1Crypto.deriveAuthProofBase64(newPassword, newAuthSaltB64, iterations);
  const newVaultSalt = Au1Crypto.randomBytes(32);
  const newVaultKdf = {
    algorithm: "PBKDF2-HMAC-SHA256",
    salt_base64: Au1Crypto.bytesToBase64(newVaultSalt),
    iterations
  };
  const derivedNew = await Au1Crypto.deriveVaultKeyWithRaw(newPassword, newVaultSalt, iterations);
  const restoredVault = {
    ...ctx.vault,
    version: 1,
    updated_at: Math.floor(Date.now() / 1000)
  };
  const newEnvelope = await Au1Crypto.encryptVaultEnvelope(restoredVault, derivedNew.key, newVaultKdf);
  const newWrapper = await Au1Crypto.wrapVaultKeyWithRecovery({
    scalarBytes: ctx.replacementKey.scalarBytes,
    accountId: ctx.accountId,
    generation: ctx.recoveryGeneration + 1,
    rawVaultKeyB64: derivedNew.rawB64
  });

  const compRes = await fetchWithTimeout(`${serverUrl}/api/recovery/complete`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${ctx.recoveryToken}`,
      "X-Vault-Token": ctx.recoveryToken
    },
    body: JSON.stringify({
      account_id: ctx.accountId,
      expected_version: ctx.accountVersion,
      expected_etag: ctx.accountEtag,
      new_auth_salt_base64: newAuthSaltB64,
      new_auth_proof_base64: newAuthProofB64,
      new_kdf_iterations: iterations,
      new_envelope: newEnvelope,
      recovery_public_key_base64url: ctx.replacementKey.publicKeyB64u,
      recovery_wrapper: newWrapper
    })
  });
  const compData = await readJsonSafe(compRes);
  if (!compRes.ok || !compData.success) {
    throw new Error(compData.error || "Failed to complete account recovery");
  }

  const recUsername = ctx.username;
  const recAccountId = ctx.accountId;
  wipeInMemoryRecoveryContext();

  // Auto-unlock cleanly via fresh ZK prelogin/login
  const preRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/prelogin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: recUsername })
  });
  const preData = await readJsonSafe(preRes);
  if (preRes.ok && preData.mode === "zk" && preData.auth_salt_base64) {
    const loginProof = await Au1Crypto.deriveAuthProofBase64(newPassword, preData.auth_salt_base64, Number(preData.kdf_iterations) || iterations);
    const loginRes = await fetchWithTimeout(`${serverUrl}/api/auth/zk/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: recUsername, auth_proof_base64: loginProof })
    });
    const loginData = await readJsonSafe(loginRes);
    const tok = loginData.token || loginData.session_token;
    if (loginRes.ok && tok) {
      return await fetchBlobAndDecrypt({
        serverUrl,
        token: tok,
        password: newPassword,
        username: recUsername,
        accountId: recAccountId
      });
    }
  }
  return { success: true, unlocked: false, username: recUsername, serverUrl };
}

/**
 * Mutate the local vault, encrypt locally with cached K_vault + rotated IV,
 * and PUT /api/vault/blob with deterministic 409 LWW conflict resolution.
 */
async function commitVaultMutation(serverUrl, mutateFn) {
  const session = await ensureUnlockedSession();
  const baseVault = session.vault;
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
      await clearSessionSecrets("session_expired", { clearPin: true });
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
        await clearSessionSecrets("session_expired", { clearPin: true });
        throw new Error("Vault session expired. Please unlock again.");
      }
      const remoteData = await readJsonSafe(getRes);
      if (!getRes.ok || !remoteData.envelope) {
        throw new Error(remoteData.error || "Failed to fetch latest vault during conflict merge");
      }

      if (hasKdfChanged(workingEnvelope, remoteData.envelope)) {
        await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
        throw new Error("Vault encryption key changed remotely. Please unlock again.");
      }

      let decryptedRemote;
      try {
        decryptedRemote = await Au1Crypto.decryptVaultEnvelope(remoteData.envelope, session.key);
      } catch (err) {
        await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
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
    await clearSessionSecrets("session_expired", { clearPin: true });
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
    await clearSessionSecrets("session_expired", { clearPin: true });
    throw new Error("Vault session expired. Please unlock again.");
  }
  const fbData = await readJsonSafe(fbRes);
  if (!fbRes.ok || fbData.error) {
    throw new Error(fbData.error || `Request failed (${fbRes.status})`);
  }
  return { res: fbRes, data: fbData };
}

function isVault(vault) {
  const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
  return isObject(vault) && Array.isArray(vault.items) && vault.items.every(isObject)
    && (vault.folders == null || (Array.isArray(vault.folders) && vault.folders.every(name => typeof name === "string")));
}

// The server cannot open the vault, so this device proves that the cloud file holds one before it replaces anything.
async function commitPulledVault(serverUrl, pulled) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const { envelope, expected_etag, revision } = pulled;
  const opens = await Au1Crypto.decryptVaultEnvelope(envelope, session.key).then(({ vault }) => isVault(vault), () => false);
  const res = await fetchWithTimeout(`${serverUrl}/api/sync/${opens ? "commit" : "unreadable"}`, {
    method: "POST",
    headers: { ...(await getAuthHeaders()), "Content-Type": "application/json" },
    body: JSON.stringify(opens ? { envelope, expected_etag, revision } : { revision })
  });
  const data = await readJsonSafe(res);
  if (!opens) throw new Error(data.error || "The cloud file cannot be opened. Your vault was not changed.");
  if (!res.ok || !data.success) throw new Error(data.error || "Failed to store the pulled vault");
}

async function refreshVaultAfterSyncPull(serverUrl, pullData) {
  const session = await ensureUnlockedSession({ refreshTimer: false });
  const blobRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, {
    headers: await getAuthHeaders()
  });
  if (blobRes.status === 401) {
    await clearSessionSecrets("session_expired", { clearPin: true });
    throw new Error("Vault session expired. Please unlock again.");
  }
  const blobData = await readJsonSafe(blobRes);
  if (!blobRes.ok || !blobData.envelope) {
    throw new Error(blobData.error || "Failed to fetch vault blob after sync pull");
  }

  if (hasKdfChanged(session.envelope, blobData.envelope)) {
    await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
    throw new Error("Cloud vault encryption key changed. Please unlock again.");
  }

  let decrypted;
  try {
    decrypted = await Au1Crypto.decryptVaultEnvelope(blobData.envelope, session.key);
  } catch (err) {
    await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
    throw new Error("Cloud vault encryption key changed. Please unlock again.");
  }

  await persistUpdatedVault(decrypted.vault, blobData.envelope, blobData.etag || null);
  const out = { ...pullData };
  if (out.item_count === undefined) {
    out.item_count = Array.isArray(decrypted.vault?.items) ? decrypted.vault.items.length : 0;
  }
  return out;
}

// ---------------------------------------------------------------------------
// FIDO2 / WebAuthn Passkey Provider (ES256 / P-256, Zero-Knowledge E2EE)
// ---------------------------------------------------------------------------

// Au1Password software authenticator AAGUID (16 bytes)
const AU1_WEBAUTHN_AAGUID = new Uint8Array([
  0xa1, 0x10, 0x50, 0x61, 0x73, 0x73, 0x4b, 0x65,
  0x79, 0x56, 0x61, 0x75, 0x6c, 0x74, 0x00, 0x01
]);

function webauthnToB64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function webauthnFromB64Url(str) {
  if (!str || typeof str !== "string") return new Uint8Array(0);
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 ? "=".repeat(4 - (norm.length % 4)) : "";
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatUint8(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function cborHeader(majorType, len) {
  const mt = majorType << 5;
  if (len < 24) return new Uint8Array([mt | len]);
  if (len < 0x100) return new Uint8Array([mt | 24, len]);
  if (len < 0x10000) return new Uint8Array([mt | 25, (len >> 8) & 0xff, len & 0xff]);
  return new Uint8Array([
    mt | 26,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff
  ]);
}

function cborEncodeInt(n) {
  if (n >= 0) return cborHeader(0, n);
  return cborHeader(1, -1 - n);
}

function cborEncodeBytes(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return concatUint8(cborHeader(2, arr.length), arr);
}

function cborEncodeText(str) {
  const utf8 = new TextEncoder().encode(String(str));
  return concatUint8(cborHeader(3, utf8.length), utf8);
}

function cborEncodeMapEntries(entries) {
  const chunks = [cborHeader(5, entries.length)];
  for (const [kBytes, vBytes] of entries) {
    chunks.push(kBytes, vBytes);
  }
  return concatUint8(...chunks);
}

function encodeCoseEs256PublicKey(xBytes, yBytes) {
  // COSE_Key map: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
  return cborEncodeMapEntries([
    [cborEncodeInt(1), cborEncodeInt(2)],
    [cborEncodeInt(3), cborEncodeInt(-7)],
    [cborEncodeInt(-1), cborEncodeInt(1)],
    [cborEncodeInt(-2), cborEncodeBytes(xBytes)],
    [cborEncodeInt(-3), cborEncodeBytes(yBytes)]
  ]);
}

function encodeNoneAttestationObject(authData) {
  // { "fmt": "none", "attStmt": {}, "authData": bstr }
  return cborEncodeMapEntries([
    [cborEncodeText("fmt"), cborEncodeText("none")],
    [cborEncodeText("attStmt"), cborHeader(5, 0)],
    [cborEncodeText("authData"), cborEncodeBytes(authData)]
  ]);
}

function rawEcdsaP256ToDer(rawSig) {
  const sig = rawSig instanceof Uint8Array ? rawSig : new Uint8Array(rawSig);
  if (sig.length !== 64) {
    throw new Error("Unexpected P-256 signature length");
  }
  const encodeDerInt = (part) => {
    let start = 0;
    while (start < part.length - 1 && part[start] === 0) start++;
    let trimmed = part.subarray(start);
    if (trimmed[0] & 0x80) {
      trimmed = concatUint8(new Uint8Array([0]), trimmed);
    }
    return concatUint8(new Uint8Array([0x02, trimmed.length]), trimmed);
  };
  const rDer = encodeDerInt(sig.subarray(0, 32));
  const sDer = encodeDerInt(sig.subarray(32, 64));
  const body = concatUint8(rDer, sDer);
  return concatUint8(new Uint8Array([0x30, body.length]), body);
}

function isValidWebAuthnRpId(rpId, pageHost) {
  const rp = String(rpId || "").trim().toLowerCase().replace(/\.$/, "");
  const host = String(pageHost || "").trim().toLowerCase().replace(/\.$/, "");
  if (!rp || !host) return false;
  if (rp === host) return true;
  // Disallow IP addresses as registrable suffix
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":")) return false;
  return host.endsWith("." + rp) && rp.includes(".");
}

function findPasskeysForRp(items, rpId, allowCredentialIds = null) {
  const rpLower = String(rpId || "").trim().toLowerCase();
  const allowSet = Array.isArray(allowCredentialIds) && allowCredentialIds.length > 0
    ? new Set(allowCredentialIds.map((c) => (typeof c === "string" ? c : c?.id)).filter(Boolean))
    : null;
  return (Array.isArray(items) ? items : []).filter((it) => {
    if (!it || it.trashed || it.archived || it.type !== "passkey" || !it.passkey) return false;
    const pk = it.passkey;
    if (!pk.credentialId || !pk.privateKeyJwk) return false;
    const itemRp = String(pk.rpId || "").trim().toLowerCase();
    if (itemRp !== rpLower) return false;
    if (allowSet && !allowSet.has(pk.credentialId)) return false;
    return true;
  });
}

async function handleWebAuthnCreate(request, sender) {
  const tabCtx = resolveVerifiedTabContext(sender, request?.options?.rp?.id);
  if (!tabCtx.ok) {
    return { success: false, error: tabCtx.error || "Untrusted origin" };
  }
  const opts = request?.options || {};
  const rpId = String(opts.rp?.id || tabCtx.host || "").trim().toLowerCase();
  if (!isValidWebAuthnRpId(rpId, tabCtx.host)) {
    return { success: false, error: "Invalid RP ID for origin" };
  }
  const challengeB64u = String(opts.challenge || "");
  if (!challengeB64u) {
    return { success: false, error: "Missing WebAuthn challenge" };
  }

  // Verify ES256 (-7) is accepted when pubKeyCredParams is provided
  if (Array.isArray(opts.pubKeyCredParams) && opts.pubKeyCredParams.length > 0) {
    const supportsEs256 = opts.pubKeyCredParams.some((p) => p && p.type === "public-key" && Number(p.alg) === -7);
    if (!supportsEs256) {
      return { success: false, fallback: true, error: "Unsupported algorithm" };
    }
  }

  let session;
  try {
    session = await ensureUnlockedSession();
  } catch (err) {
    return { success: false, locked: true, error: err?.message || "Vault is locked" };
  }

  // Enforce excludeCredentials per WebAuthn spec
  if (Array.isArray(opts.excludeCredentials) && opts.excludeCredentials.length > 0) {
    const excludeIds = opts.excludeCredentials.map((c) => c?.id).filter(Boolean);
    const existing = findPasskeysForRp(session.vault?.items, rpId, excludeIds);
    if (existing.length > 0) {
      return {
        success: false,
        errorName: "InvalidStateError",
        error: "A passkey for this account is already registered in Au1Password."
      };
    }
  }

  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const publicKeySpki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));

  const xBytes = webauthnFromB64Url(publicKeyJwk.x);
  const yBytes = webauthnFromB64Url(publicKeyJwk.y);
  const cosePubKey = encodeCoseEs256PublicKey(xBytes, yBytes);

  const credentialIdBytes = new Uint8Array(32);
  crypto.getRandomValues(credentialIdBytes);
  const credentialIdB64u = webauthnToB64Url(credentialIdBytes);

  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5D
  const flags = new Uint8Array([0x5d]);
  const signCount = new Uint8Array([0, 0, 0, 0]);
  const credIdLen = new Uint8Array([(credentialIdBytes.length >> 8) & 0xff, credentialIdBytes.length & 0xff]);
  const authData = concatUint8(rpIdHash, flags, signCount, AU1_WEBAUTHN_AAGUID, credIdLen, credentialIdBytes, cosePubKey);
  const attestationObject = encodeNoneAttestationObject(authData);

  const clientDataObj = {
    type: "webauthn.create",
    challenge: challengeB64u,
    origin: tabCtx.origin,
    crossOrigin: false
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));

  const userName = String(opts.user?.name || "").slice(0, 256);
  const userDisplayName = String(opts.user?.displayName || userName || rpId).slice(0, 256);
  const userHandleB64u = String(opts.user?.id || "");
  const rpName = String(opts.rp?.name || rpId).slice(0, 256);
  const nowSec = Math.floor(Date.now() / 1000);

  const itemToSave = {
    id: generateItemId(),
    title: rpName && rpName !== rpId ? `${rpName} (${rpId})` : rpId,
    url: tabCtx.origin,
    username: userName || userDisplayName,
    password: "",
    type: "passkey",
    category: "Passkeys",
    folder: "Personal",
    notes: `Passkey for ${rpId}`,
    passkey: {
      credentialId: credentialIdB64u,
      rpId,
      rpName,
      userHandle: userHandleB64u,
      userName,
      userDisplayName,
      alg: -7,
      privateKeyJwk,
      publicKeySpkiB64u: webauthnToB64Url(publicKeySpki),
      signCount: 0,
      createdAt: nowSec
    },
    updated_at: nowSec
  };

  await commitVaultMutation(await getServerUrl(), (vault) => applyItemSave(vault, itemToSave).vault);

  return {
    success: true,
    credential: {
      id: credentialIdB64u,
      rawIdB64u: credentialIdB64u,
      clientDataJSONB64u: webauthnToB64Url(clientDataBytes),
      attestationObjectB64u: webauthnToB64Url(attestationObject),
      authDataB64u: webauthnToB64Url(authData),
      publicKeySpkiB64u: webauthnToB64Url(publicKeySpki),
      transports: ["internal", "hybrid"]
    }
  };
}

async function handleWebAuthnListForRp(request, sender) {
  const tabCtx = resolveVerifiedTabContext(sender, request?.rpId);
  if (!tabCtx.ok) {
    return { success: false, error: tabCtx.error || "Untrusted origin", passkeys: [] };
  }
  const rpId = String(request?.rpId || tabCtx.host || "").trim().toLowerCase();
  if (!isValidWebAuthnRpId(rpId, tabCtx.host)) {
    return { success: false, error: "Invalid RP ID for origin", passkeys: [] };
  }
  let session;
  try {
    session = await ensureUnlockedSession({ refreshTimer: false });
  } catch (err) {
    return { success: false, locked: true, error: err?.message || "Vault is locked", passkeys: [] };
  }
  const matches = findPasskeysForRp(session.vault?.items, rpId, request?.allowCredentials);
  return {
    success: true,
    locked: false,
    rpId,
    passkeys: matches.map((it) => ({
      id: it.id,
      credentialId: it.passkey.credentialId,
      rpId: it.passkey.rpId,
      rpName: it.passkey.rpName || it.title || it.passkey.rpId,
      userName: it.passkey.userName || it.username || "",
      userDisplayName: it.passkey.userDisplayName || it.passkey.userName || it.username || ""
    }))
  };
}

async function handleWebAuthnGet(request, sender) {
  const tabCtx = resolveVerifiedTabContext(sender, request?.options?.rpId);
  if (!tabCtx.ok) {
    return { success: false, error: tabCtx.error || "Untrusted origin" };
  }
  const opts = request?.options || {};
  const rpId = String(opts.rpId || tabCtx.host || "").trim().toLowerCase();
  if (!isValidWebAuthnRpId(rpId, tabCtx.host)) {
    return { success: false, error: "Invalid RP ID for origin" };
  }
  const challengeB64u = String(opts.challenge || "");
  if (!challengeB64u) {
    return { success: false, error: "Missing WebAuthn challenge" };
  }

  let session;
  try {
    session = await ensureUnlockedSession();
  } catch (err) {
    return { success: false, locked: true, error: err?.message || "Vault is locked" };
  }

  const matches = findPasskeysForRp(session.vault?.items, rpId, opts.allowCredentials);
  const chosenId = String(request?.credentialId || "");
  const item = chosenId
    ? matches.find((m) => m.passkey.credentialId === chosenId)
    : matches[0];
  if (!item || !item.passkey?.privateKeyJwk) {
    return { success: false, error: "Passkey not found" };
  }

  const pk = item.passkey;
  const nextSignCount = (Number(pk.signCount) || 0) + 1;

  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  // Flags: UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) = 0x1D
  const flags = new Uint8Array([0x1d]);
  const signCountBytes = new Uint8Array([
    (nextSignCount >>> 24) & 0xff,
    (nextSignCount >>> 16) & 0xff,
    (nextSignCount >>> 8) & 0xff,
    nextSignCount & 0xff
  ]);
  const authenticatorData = concatUint8(rpIdHash, flags, signCountBytes);

  const clientDataObj = {
    type: "webauthn.get",
    challenge: challengeB64u,
    origin: tabCtx.origin,
    crossOrigin: false
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedPayload = concatUint8(authenticatorData, clientDataHash);

  const privateKey = await crypto.subtle.importKey(
    "jwk",
    pk.privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const rawSig = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    signedPayload
  ));
  const derSig = rawEcdsaP256ToDer(rawSig);

  // Best-effort increment signCount in vault without blocking assertion return on offline servers
  const updatedItem = {
    ...item,
    passkey: { ...pk, signCount: nextSignCount },
    updated_at: Math.floor(Date.now() / 1000)
  };
  commitVaultMutation(await getServerUrl(), (vault) => applyItemSave(vault, updatedItem).vault).catch(() => {});

  return {
    success: true,
    credential: {
      id: pk.credentialId,
      rawIdB64u: pk.credentialId,
      clientDataJSONB64u: webauthnToB64Url(clientDataBytes),
      authenticatorDataB64u: webauthnToB64Url(authenticatorData),
      signatureB64u: webauthnToB64Url(derSig),
      userHandleB64u: pk.userHandle || ""
    }
  };
}


// Chrome Runtime Message Dispatcher
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  (async () => {
    try {
      if (POPUP_ONLY_ACTIONS.has(request.action) && !isExtensionInternalSender(sender)) {
        sendResponse({ success: false, error: "This action is available only to extension pages" });
        return;
      }
      if (sender?.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) {
        sendResponse({ success: false, error: "External extension sender rejected" });
        return;
      }

      let cachedServerUrl = null;
      const resolveServerUrl = async () => (cachedServerUrl ??= await getServerUrl());

      if (request.action === "getServerUrl") {
        sendResponse({ success: true, serverUrl: await resolveServerUrl() });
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
        await clearSessionSecrets("server_switched", { clearPin: true });
        sendResponse({ success: true, serverUrl: check.serverUrl });
        return;
      }

      if (request.action === "getAutoLockMins") {
        const autoLockMins = await getAutoLockMins();
        sendResponse({ success: true, autoLockMins });
        return;
      }

      if (request.action === "setAutoLockMins") {
        const rawVal = request.autoLockMins;
        const val = Number(rawVal);
        if (
          rawVal === null ||
          rawVal === "" ||
          typeof rawVal === "boolean" ||
          !Number.isInteger(val) ||
          !ALLOWED_AUTO_LOCK_MINS.has(val)
        ) {
          sendResponse({ success: false, error: "Invalid auto-lock timeout" });
          return;
        }
        const currentSettings = await getExtSettings();
        const nextSettings = {
          ...currentSettings,
          autoLockEnabled: val > 0,
          autoLockMins: val > 0 ? val : currentSettings.autoLockMins
        };
        if (chrome.storage?.local) {
          await chrome.storage.local.set({
            autoLockMins: val,
            extSettings: nextSettings
          });
        }
        lastAutoLockRefreshAt = 0;
        lastAutoLockRefreshMins = null;
        const sessionData = await sessionGet(["vaultKeyB64", "lockState"]);
        if ((inMemoryKey && inMemoryVault) || (sessionData.vaultKeyB64 && sessionData.lockState === "unlocked")) {
          await refreshAutoLock(val);
        }
        sendResponse({ success: true, autoLockMins: val });
        return;
      }

      if (request.action === "getExtSettings") {
        const [settings, pinSnap] = await Promise.all([
          getExtSettings(),
          getPinStatusSnapshot()
        ]);
        sendResponse({
          success: true,
          settings,
          pinConfigured: pinSnap.pinConfigured,
          pinUnlockAvailable: pinSnap.pinUnlockAvailable
        });
        return;
      }

      if (request.action === "updateExtSettings") {
        let patch;
        if (request.settings !== undefined) {
          patch = request.settings;
        } else if (request.patch !== undefined) {
          patch = request.patch;
        } else {
          patch = {};
          for (const key of Object.keys(DEFAULT_EXT_SETTINGS)) {
            if (Object.prototype.hasOwnProperty.call(request, key)) {
              patch[key] = request[key];
            }
          }
        }
        sendResponse(await setExtSettings(patch));
        return;
      }

      if (request.action === "setPinLock") {
        sendResponse(await handleSetPinLock(request));
        return;
      }

      if (request.action === "clearPinLock") {
        sendResponse(await handleClearPinLock());
        return;
      }

      if (request.action === "getNeverSaveOrigins") {
        const map = await readNeverSaveOriginsMap();
        sendResponse({ success: true, origins: sortedNeverSaveOrigins(map) });
        return;
      }

      if (request.action === "removeNeverSaveOrigin") {
        const origin = typeof request.origin === "string" ? request.origin.trim() : "";
        if (!origin) {
          sendResponse({ success: false, error: "Origin is required" });
          return;
        }
        const map = await readNeverSaveOriginsMap();
        delete map[origin];
        if (chrome.storage?.local) {
          if (Object.keys(map).length === 0) {
            await chrome.storage.local.remove("neverSaveOrigins");
          } else {
            await chrome.storage.local.set({ neverSaveOrigins: map });
          }
        }
        sendResponse({ success: true, origins: sortedNeverSaveOrigins(map) });
        return;
      }

      if (request.action === "clearNeverSaveOrigins") {
        if (chrome.storage?.local) {
          await chrome.storage.local.remove("neverSaveOrigins");
        }
        sendResponse({ success: true, origins: [] });
        return;
      }

      if (request.action === "getStatus") {
        const serverUrl = await resolveServerUrl();
        let localSession = null;
        try {
          localSession = await ensureUnlockedSession({ refreshTimer: false });
        } catch (e) {
          localSession = null;
        }

        const [extSettings, pinMeta] = await Promise.all([
          getExtSettings(),
          getPinStatusSnapshot(Boolean(localSession))
        ]);

        if (localSession) {
          setLockBadge(false);
          const sessionMeta = await sessionGet(["lastServerMeta"]);
          const cachedMeta = sessionMeta.lastServerMeta?.serverUrl === serverUrl ? sessionMeta.lastServerMeta : {};
          sendResponse({
            success: true,
            data: {
              ...cachedMeta,
              exists: cachedMeta.exists ?? true,
              unlocked: true,
              username: localSession.username || undefined,
              account_id: localSession.accountId || undefined,
              lastLockReason: null,
              extSettings,
              pinConfigured: pinMeta.pinConfigured,
              pinUnlockAvailable: false
            },
            extSettings,
            pinConfigured: pinMeta.pinConfigured,
            pinUnlockAvailable: false,
            serverUrl
          });
          return;
        }

        if (pinMeta.pinUnlockAvailable) {
          setLockBadge(true);
          const sessionMeta = await sessionGet(["lastUsername", "vaultAccountId", "lastServerMeta"]);
          const cachedMeta = sessionMeta.lastServerMeta?.serverUrl === serverUrl ? sessionMeta.lastServerMeta : {};
          sendResponse({
            success: true,
            data: {
              ...cachedMeta,
              exists: cachedMeta.exists ?? true,
              unlocked: false,
              username: sessionMeta.lastUsername || undefined,
              account_id: sessionMeta.vaultAccountId || undefined,
              lastLockReason: pinMeta.lastLockReason,
              extSettings,
              pinConfigured: true,
              pinUnlockAvailable: true
            },
            extSettings,
            pinConfigured: true,
            pinUnlockAvailable: true,
            serverUrl
          });
          return;
        }

        let serverData = {};
        try {
          const res = await fetchWithTimeout(`${serverUrl}/api/vault/status`, {
            headers: await getAuthHeaders()
          });
          serverData = await readJsonSafe(res);
          await sessionSet({
            lastServerMeta: {
              serverUrl,
              exists: serverData.exists,
              mode: serverData.mode,
              zk_supported: serverData.zk_supported,
              user_count: serverData.user_count
            }
          });
        } catch (err) {
          if (!pinMeta.pinUnlockAvailable) throw err;
          serverData = { offline: true };
        }
        // Never treat server-reported unlocked/session_token as an unlocked local ZK session
        sendResponse({
          success: true,
          data: {
            exists: serverData.exists,
            mode: serverData.mode,
            zk_supported: serverData.zk_supported,
            user_count: serverData.user_count,
            offline: serverData.offline,
            unlocked: false,
            lastLockReason: pinMeta.lastLockReason,
            extSettings,
            pinConfigured: pinMeta.pinConfigured,
            pinUnlockAvailable: pinMeta.pinUnlockAvailable
          },
          extSettings,
          pinConfigured: pinMeta.pinConfigured,
          pinUnlockAvailable: pinMeta.pinUnlockAvailable,
          serverUrl
        });
        return;
      }

      const sendUnlockResult = async (result, { broadcastTabs = false } = {}) => {
        let closeActionPopup = false;
        if (result?.success && result?.unlocked) {
          const pending = (await sessionGet(["pendingUnlockTab"]))?.pendingUnlockTab;
          closeActionPopup = pending?.launchedVia === "action_popup";
        }
        let broadcastedTabs = null;
        if (broadcastTabs && result?.success && result?.unlocked) {
          broadcastedTabs = await broadcastVaultUnlockedToTabs();
        }
        sendResponse(closeActionPopup ? { ...result, closeActionPopup: true } : result);
        if (result?.success && result?.unlocked) {
          await notifyPendingUnlockTab(broadcastedTabs);
        }
      };

      if (request.action === "unlockWithPin") {
        await sendUnlockResult(await withUnlockLock(() => handleUnlockWithPin(request)), { broadcastTabs: true });
        return;
      }

      if (request.action === "register") {
        const serverUrl = await resolveServerUrl();
        await sendUnlockResult(await withUnlockLock(() => handleZkRegister(serverUrl, request)));
        return;
      }

      if (request.action === "unlock") {
        const serverUrl = await resolveServerUrl();
        await sendUnlockResult(await withUnlockLock(() => handleZkUnlock(serverUrl, request)));
        return;
      }

      if (request.action === "verify2faAndDecrypt") {
        const serverUrl = await resolveServerUrl();
        await sendUnlockResult(await withUnlockLock(() => handleVerify2faAndDecrypt(serverUrl, request)));
        return;
      }

      if (request.action === "useBackupCodeAndDecrypt") {
        const serverUrl = await resolveServerUrl();
        await sendUnlockResult(await withUnlockLock(() => handleUseBackupCodeAndDecrypt(serverUrl, request)));
        return;
      }

      if (request.action === "getRecoveryState") {
        sendResponse(await handleGetRecoveryState(await resolveServerUrl()));
        return;
      }

      if (request.action === "enrollRecovery") {
        sendResponse(await handleEnrollRecovery(await resolveServerUrl(), request));
        return;
      }

      if (request.action === "rotateRecovery") {
        sendResponse(await handleRotateRecovery(await resolveServerUrl(), request));
        return;
      }

      if (request.action === "revokeRecovery") {
        sendResponse(await handleRevokeRecovery(await resolveServerUrl()));
        return;
      }

      if (request.action === "stageBackupCodes") {
        sendResponse(await handleStageBackupCodes(await resolveServerUrl()));
        return;
      }

      if (request.action === "activateBackupCodes") {
        sendResponse(await handleActivateBackupCodes(await resolveServerUrl(), request));
        return;
      }

      if (request.action === "cancelBackupCodes") {
        sendResponse(await handleCancelBackupCodes(await resolveServerUrl(), request));
        return;
      }

      if (request.action === "startRecoveryRestore") {
        const serverUrl = await resolveServerUrl();
        sendResponse(await withUnlockLock(() => handleStartRecoveryRestore(serverUrl, request)));
        return;
      }

      if (request.action === "completeRecoveryRestore") {
        const serverUrl = await resolveServerUrl();
        await sendUnlockResult(await withUnlockLock(() => handleCompleteRecoveryRestore(serverUrl, request)));
        return;
      }

      if (request.action === "cancelRecoveryRestore") {
        wipeInMemoryRecoveryContext();
        sendResponse({ success: true });
        return;
      }

      if (request.action === "generateRecoveryKeyPair") {
        const kp = await Au1Crypto.generateRecoveryKeyPair();
        zeroBytesArray(kp.scalarBytes);
        sendResponse({ success: true, recoveryKeyString: kp.recoveryKeyString, publicKeyB64u: kp.publicKeyB64u });
        return;
      }

      if (request.action === "lock") {
        const clearPin = request.clearPin === true || request.keepPin === false;
        await performLock({ reason: "locked", notifyServer: true, clearPin });
        const pinSnap = await getPinStatusSnapshot(false);
        sendResponse({
          success: true,
          data: {
            locked: true,
            pinConfigured: pinSnap.pinConfigured,
            pinUnlockAvailable: pinSnap.pinUnlockAvailable
          },
          pinConfigured: pinSnap.pinConfigured,
          pinUnlockAvailable: pinSnap.pinUnlockAvailable
        });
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

      if (request.action === "refreshVaultFromServer") {
        const session = await ensureUnlockedSession({ refreshTimer: false });
        const serverUrl = await resolveServerUrl();
        let blobRes;
        try {
          blobRes = await fetchWithTimeout(`${serverUrl}/api/vault/blob`, {
            headers: await getAuthHeaders()
          });
        } catch (_) {
          sendResponse({ success: false, offline: true });
          return;
        }
        if (blobRes.status === 401) {
          await clearSessionSecrets("session_expired", { clearPin: true });
          sendResponse({ success: false, locked: true, error: "Vault session expired. Please unlock again." });
          return;
        }
        const blobData = await readJsonSafe(blobRes);
        if (!blobRes.ok || !blobData.envelope) {
          sendResponse({ success: false, error: blobData.error || "Failed to refresh vault" });
          return;
        }
        if (blobData.etag && session.etag && blobData.etag === session.etag) {
          sendResponse({
            success: true,
            changed: false,
            etag: session.etag,
            items: Array.isArray(session.vault?.items) ? session.vault.items : []
          });
          return;
        }
        if (hasKdfChanged(session.envelope, blobData.envelope)) {
          await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
          sendResponse({ success: false, locked: true, error: "Cloud vault encryption key changed. Please unlock again." });
          return;
        }
        let decrypted;
        try {
          decrypted = await Au1Crypto.decryptVaultEnvelope(blobData.envelope, session.key);
        } catch (_) {
          await performLock({ reason: "key_rotated", notifyServer: false, clearPin: true });
          sendResponse({ success: false, locked: true, error: "Cloud vault encryption key changed. Please unlock again." });
          return;
        }
        await persistUpdatedVault(decrypted.vault, blobData.envelope, blobData.etag || null);
        sendResponse({
          success: true,
          changed: true,
          etag: blobData.etag || null,
          items: Array.isArray(decrypted.vault?.items) ? decrypted.vault.items : []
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
        const serverUrl = await resolveServerUrl();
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
        const serverUrl = await resolveServerUrl();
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
        try {
          const session = await ensureUnlockedSession();
          const items = Array.isArray(session.vault?.items) ? session.vault.items : [];
          const matched = matchLoginsForHost(items, resolved.host);
          sendResponse({ success: true, locked: false, matched, total: items.length });
        } catch (err) {
          sendResponse({ success: false, locked: true, error: err?.message || "Vault is locked", matched: [] });
        }
        return;
      }

      if (request.action === "openUnlockPopup") {
        const tabCtx = resolveVerifiedTabContext(sender, request.host);
        if (!tabCtx.ok) {
          sendResponse({ success: false, error: tabCtx.error });
          return;
        }
        sendResponse(await openUnlockPopupForTab(tabCtx));
        return;
      }

      if (request.action === "captureLoginCandidate") {
        const creds = request.creds;
        if (!creds || typeof creds.password !== "string" || !creds.password) {
          sendResponse({ success: true, captured: false });
          return;
        }
        const tabCtx = resolveVerifiedTabContext(sender, creds.host);
        if (!tabCtx.ok) {
          sendResponse({ success: false, error: tabCtx.error });
          return;
        }
        const key = String(tabCtx.tabId);
        if (await isNeverSaveOrigin(tabCtx.origin)) {
          await wipePendingLoginSaveForTab(tabCtx.tabId);
          sendResponse({ success: true, captured: false, ignored: true });
          return;
        }
        const username = String(creds.username || "").slice(0, 512);
        try {
          const session = await ensureUnlockedSession({ refreshTimer: false });
          const existingSuggestion = buildLoginSuggestion(
            session.vault?.items,
            { username, password: creds.password },
            tabCtx.host
          );
          if (!existingSuggestion) {
            await wipePendingLoginSaveForTab(tabCtx.tabId);
            sendResponse({ success: true, captured: false, reason: "already_saved" });
            return;
          }
        } catch (_) {
          // Vault is locked; still keep transient candidate in session storage until post-login confirmation.
        }
        const now = Date.now();
        const map = await readPendingLoginSaves();
        map[key] = {
          tabId: tabCtx.tabId,
          origin: tabCtx.origin,
          host: tabCtx.host,
          username,
          password: String(creds.password),
          sourceUrl: tabCtx.tabUrl,
          sourceHadPasswordField: true,
          createdAt: now,
          expiresAt: now + PENDING_SAVE_TTL_MS
        };
        await writePendingLoginSaves(map);
        sendResponse({ success: true, captured: true, expiresAt: map[key].expiresAt });
        return;
      }

      if (request.action === "getPendingLoginSave") {
        const tabCtx = resolveVerifiedTabContext(sender);
        if (!tabCtx.ok) {
          sendResponse({ success: true, eligible: false });
          return;
        }
        const key = String(tabCtx.tabId);
        const map = await readPendingLoginSaves();
        const entry = map[key];
        if (!entry || entry.origin !== tabCtx.origin || Date.now() > Number(entry.expiresAt || 0)) {
          sendResponse({ success: true, eligible: false });
          return;
        }
        if (await isNeverSaveOrigin(tabCtx.origin)) {
          delete map[key];
          await writePendingLoginSaves(map);
          sendResponse({ success: true, eligible: false });
          return;
        }
        const outcome = typeof request.outcome === "string" ? request.outcome : "succeeded";
        if (outcome === "failed" || outcome === "still_on_form") {
          delete map[key];
          await writePendingLoginSaves(map);
          sendResponse({ success: true, eligible: false });
          return;
        }
        if (outcome === "pending_2fa") {
          sendResponse({ success: true, eligible: false, pending_2fa: true });
          return;
        }
        const meta = await buildSafePendingMetadata(entry);
        if (meta.alreadySaved) {
          delete map[key];
          await writePendingLoginSaves(map);
          sendResponse({ success: true, eligible: false, reason: "already_saved" });
          return;
        }
        sendResponse({
          success: true,
          eligible: true,
          actionType: meta.actionType,
          host: meta.host,
          username: meta.username,
          title: meta.title,
          locked: meta.locked
        });
        return;
      }

      if (request.action === "commitPendingLoginSave") {
        const tabCtx = resolveVerifiedTabContext(sender);
        if (!tabCtx.ok) {
          sendResponse({ success: false, error: tabCtx.error });
          return;
        }
        const key = String(tabCtx.tabId);
        const map = await readPendingLoginSaves();
        const entry = map[key];
        if (!entry || entry.origin !== tabCtx.origin || Date.now() > Number(entry.expiresAt || 0)) {
          sendResponse({ success: false, expired: true, error: "Save prompt expired" });
          return;
        }
        let session;
        try {
          session = await ensureUnlockedSession();
        } catch (err) {
          sendResponse({ success: false, locked: true, error: err?.message || "Vault is locked" });
          return;
        }
        const suggestion = buildLoginSuggestion(
          session.vault?.items,
          { username: entry.username, password: entry.password },
          entry.host
        );
        if (!suggestion) {
          delete map[key];
          await writePendingLoginSaves(map);
          sendResponse({ success: true, already_saved: true });
          return;
        }
        const itemToSave = {
          id: suggestion.id || generateItemId(),
          title: suggestion.title,
          url: entry.origin,
          username: entry.username,
          password: entry.password,
          type: "login",
          category: "General",
          folder: "Personal",
          updated_at: Math.floor(Date.now() / 1000)
        };
        const saved = await commitVaultMutation(await resolveServerUrl(), (vault) => applyItemSave(vault, itemToSave).vault);
        delete map[key];
        await writePendingLoginSaves(map);
        sendResponse({
          success: true,
          actionType: suggestion.actionType,
          data: { ...saved.data, saved: true, count: saved.vault.items.length }
        });
        return;
      }

      if (request.action === "dismissPendingLoginSave") {
        const tabCtx = resolveVerifiedTabContext(sender);
        if (!tabCtx.ok) {
          sendResponse({ success: false, error: tabCtx.error });
          return;
        }
        if (request.neverForSite === true) {
          await markNeverSaveOrigin(tabCtx.origin);
        }
        await wipePendingLoginSaveForTab(tabCtx.tabId);
        sendResponse({ success: true });
        return;
      }

      if (request.action === "getSyncStatus") {
        const { data } = await fetchWithFallback(await resolveServerUrl(), "/api/sync/status", "/api/gdrive/status", {
          method: "GET"
        });
        sendResponse({ success: true, data });
        return;
      }

      if (request.action === "syncPush") {
        await ensureUnlockedSession();
        const { data } = await fetchWithFallback(await resolveServerUrl(), "/api/sync/push", "/api/gdrive/sync-push", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          requireSuccessField: true
        });
        sendResponse({ success: true, data });
        return;
      }

      if (request.action === "syncPull") {
        await ensureUnlockedSession();
        const serverUrl = await resolveServerUrl();
        const { data } = await fetchWithFallback(serverUrl, "/api/sync/pull", "/api/gdrive/sync-pull", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ protocol: 2 }),
          requireSuccessField: true
        });
        if (data.status === "ready") await commitPulledVault(serverUrl, data);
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

        const hasTargetTabId = Number.isInteger(request.targetTabId) && request.targetTabId > 0;
        const activeTab = hasTargetTabId
          ? await getTabById(request.targetTabId)
          : await getActiveTabInCurrentWindow();
        if (!activeTab?.id) {
          sendResponse({
            success: false,
            error: hasTargetTabId ? "Target tab not found for autofill" : "No active tab found for autofill"
          });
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

        if (!inMemoryKey || !inMemoryVault) {
          sendResponse({ success: false, error: "Vault is locked" });
          return;
        }
        if (!itemMatchesHost(item, activeHost)) {
          sendResponse({ success: false, error: "This item is not approved for the active website" });
          return;
        }

        chrome.tabs.sendMessage(activeTab.id, {
          action: "fillCredentials",
          host: activeHost,
          username: item.username || item.user || "",
          password: item.password || "",
          totp: item.totp || ""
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
        return;
      }

      if (request.action === "webauthnCreate") {
        sendResponse(await handleWebAuthnCreate(request, sender));
        return;
      }

      if (request.action === "webauthnListForRp") {
        sendResponse(await handleWebAuthnListForRp(request, sender));
        return;
      }

      if (request.action === "webauthnGet") {
        sendResponse(await handleWebAuthnGet(request, sender));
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
