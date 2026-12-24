// Unlocking with a PIN or a passkey. Neither the PIN, nor the passkey's secret, nor the vault key is ever sent.
//
// PIN: this browser keeps the vault key, wrapped with PIN + a random device secret + a share held by the server.
//      The server gives its share only for the right PIN proof, and stops after five wrong ones.
// Passkey: the server keeps the vault key, wrapped with a secret that only the passkey can produce (WebAuthn PRF).
const QuickUnlock = (() => {
  "use strict";

  const STORE = "au1_quick_unlock";
  const PRF_INPUT = "au1password/passkey-unlock/v1";
  const PIN_FORMAT = /^\d{6,12}$/;
  const el = id => document.getElementById(id);
  const utf8 = text => new TextEncoder().encode(text);

  let setupKind = null, busy = false;

  class UnlockProblem extends Error {
    constructor(code, data = {}) {
      super(I18N.en[`unlock_err_${code}`] ? t(`unlock_err_${code}`, data) : data.error || t("unlock_err_failed"));
      Object.assign(this, { code, data });
    }
  }

  async function post(path, body = {}) {
    const same = sessionGuard();
    let res;
    try {
      res = await fetch(path, { method: "POST", headers: getAuthHeaders(), body: JSON.stringify(body) });
    } catch (_) {
      throw new UnlockProblem("offline");
    }
    const data = same(await res.json().catch(() => ({})));
    if (res.status === 401 && activeSessionToken) handleSessionUnauthorized();
    same();
    if (!res.ok) throw new UnlockProblem(data.code, { ...data, left: data.attempts_left, seconds: data.retry_after });
    return data;
  }

  const encode = bytes => Au1Crypto.bytesToBase64(new Uint8Array(bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const decode = text => Au1Crypto.base64ToBytes(text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "="));

  function join(...parts) {
    const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
    parts.reduce((at, part) => (out.set(part, at), at + part.length), 0);
    return out;
  }

  async function derive(secret, info) {
    const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8(info) }, key, 256));
  }

  async function pinSecret(pin, { salt, secret, iterations }) {
    const key = await crypto.subtle.importKey("raw", utf8(pin), "PBKDF2", false, ["deriveBits"]);
    const stretched = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: decode(salt), iterations }, key, 256);
    return join(new Uint8Array(stretched), decode(secret));
  }

  const pinProof = async secret => encode(await derive(secret, "au1-pin-auth-v1"));
  const pinWrapKey = (secret, serverShare) => derive(join(secret, decode(serverShare)), "au1-pin-wrap-v1");

  async function wrapVaultKey(vaultKey, wrapKey) {
    const iv = Au1Crypto.randomBytes(12);
    const key = await crypto.subtle.importKey("raw", wrapKey, "AES-GCM", false, ["encrypt"]);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, Au1Crypto.base64ToBytes(vaultKey));
    return encode(join(iv, new Uint8Array(sealed)));
  }

  async function unwrapVaultKey(wrapKey, wrapped) {
    const bytes = decode(wrapped);
    const key = await crypto.subtle.importKey("raw", wrapKey, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, key, bytes.subarray(12)));
  }

  // What this browser remembers: { last, accounts: { [account id]: { username, passkey, pin: { id, salt, secret, iterations, wrapped } } } }

  function readStore() {
    try {
      return { accounts: {}, ...JSON.parse(localStorage.getItem(STORE)) };
    } catch (_) {
      return { accounts: {} };
    }
  }

  function remember(accountId, username, change) {
    const store = readStore();
    store.accounts[accountId] = { ...store.accounts[accountId], username, ...change };
    store.last = accountId;
    localStorage.setItem(STORE, JSON.stringify(store));
  }

  function forgetAccount(accountId) {
    const store = readStore();
    delete store.accounts[accountId];
    localStorage.setItem(STORE, JSON.stringify(store));
  }

  function lastAccount() {
    const store = readStore();
    return store.accounts[store.last] && { id: store.last, ...store.accounts[store.last] };
  }

  function passkeyObstacle() {
    const isAddress = /^[\d.]+$|:/.test(location.hostname.replace(/^\[|\]$/g, ""));
    if (isAddress) return /^127\./.test(location.hostname) ? "loopback" : "address";
    if (!window.isSecureContext) return "insecure";
    return window.PublicKeyCredential && navigator.credentials ? null : "browser";
  }

  const obstacleText = reason => t(`passkey_obstacle_${reason}`, { url: `http://localhost${location.port ? `:${location.port}` : ""}` });

  async function askPasskey(ask) {
    try {
      return await ask();
    } catch (err) {
      throw new UnlockProblem({ InvalidStateError: "passkey_exists", SecurityError: "passkey_site" }[err.name] || "passkey_cancelled");
    }
  }

  const prfOutput = credential => credential.getClientExtensionResults().prf?.results?.first;

  async function prfExtension() {
    return { prf: { eval: { first: await crypto.subtle.digest("SHA-256", utf8(PRF_INPUT)) } } };
  }

  async function getPasskey({ challenge, rp_id }, only) {
    return askPasskey(async () => navigator.credentials.get({ publicKey: {
      challenge: decode(challenge), rpId: rp_id, userVerification: "required", extensions: await prfExtension(),
      allowCredentials: only ? [{ type: "public-key", id: only }] : [],
    } }));
  }

  async function createPasskey(options) {
    const credential = await askPasskey(async () => navigator.credentials.create({ publicKey: {
      challenge: decode(options.challenge),
      rp: { id: options.rp_id, name: "Au1Password" },
      user: { id: decode(options.user_id), name: options.username, displayName: options.username },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: options.existing.map(id => ({ type: "public-key", id: decode(id) })),
      extensions: await prfExtension(),
    } }));
    const extension = credential.getClientExtensionResults().prf;
    const secret = prfOutput(credential)
      || (extension?.enabled && prfOutput(await getPasskey({ challenge: encode(Au1Crypto.randomBytes(32)), rp_id: options.rp_id }, credential.rawId)));
    if (!secret) throw new UnlockProblem("passkey_no_prf");
    return { credential, secret };
  }

  async function enter(session, rawKey, same) {
    const vaultKey = Au1Crypto.bytesToBase64(rawKey);
    zeroBytesArray(rawKey);
    const key = same(await Au1Crypto.importVaultKeyFromB64(vaultKey, false));
    activeSessionToken = session.token;
    activeVaultKeyB64 = vaultKey;
    if (!await loadVaultItems(key, session.username, session.account_id)) {
      clearClientVaultSession();
      throw new UnlockProblem("stale_key");
    }
    setVaultLockedState(false);
    renderUserBadge();
    refreshVaultAccountSecurityBanner();
    showToast(t("welcome_back", { user: session.username }));
  }

  async function attempt(button, showError, work) {
    if (busy) return;
    busy = true;
    showError("");
    button.disabled = true;
    try {
      await work();
    } catch (err) {
      if (err instanceof SessionEnded) return;
      if (!(err instanceof UnlockProblem)) console.warn("Unlock:", err);
      showError(err instanceof UnlockProblem ? err.message : t("unlock_err_failed"), err.code);
    } finally {
      busy = false;
      button.disabled = false;
    }
  }

  function unlockWithPin(event) {
    event.preventDefault();
    const same = sessionGuard(), account = lastAccount(), input = el("quickPinInput"), pin = input.value;
    if (!account?.pin) return showPassword(t("unlock_err_pin_disabled"));
    return attempt(el("btnQuickPin"), showQuickError, async () => {
      if (!pin) throw new UnlockProblem("pin_missing");
      input.value = "";
      const secret = same(await pinSecret(pin, account.pin));
      let session;
      try {
        session = await post("/api/unlock/pin", { id: account.pin.id, pin_proof: await pinProof(secret) });
      } catch (problem) {
        if (problem.code === "pin_disabled") {
          remember(account.id, account.username, { pin: undefined });
          showPassword(problem.message);
        } else {
          input.focus();
        }
        throw problem;
      }
      await enter(session, await unwrapVaultKey(await pinWrapKey(secret, session.server_share), account.pin.wrapped), same);
    });
  }

  function unlockWithPasskey(button) {
    const same = sessionGuard();
    const showError = button.id === "btnSignInPasskey" ? text => (text ? showAuthError(text) : clearAuthValidation()) : showQuickError;
    return attempt(button, showError, async () => {
      const options = await post("/api/unlock/passkey/options");
      const credential = same(await getPasskey(options));
      const secret = prfOutput(credential);
      if (!secret) throw new UnlockProblem("passkey_no_prf");
      const session = await post("/api/unlock/passkey", {
        challenge: options.challenge, credential_id: encode(credential.rawId), client_data: encode(credential.response.clientDataJSON),
        authenticator_data: encode(credential.response.authenticatorData), signature: encode(credential.response.signature),
      });
      await enter(session, await unwrapVaultKey(await derive(secret, "au1-passkey-wrap-v1"), session.wrapped_key), same);
      remember(session.account_id, session.username, { passkey: true });
    });
  }

  function showQuickError(text) {
    el("quickUnlockError").textContent = text;
    el("quickUnlockError").style.display = text ? "flex" : "none";
  }

  function showPassword(message = "") {
    const account = lastAccount();
    showAuthView("authStandardContainer");
    switchAuthTab("login");
    el("btnUsePin").hidden = !account?.pin;
    el("btnSignInPasskey").hidden = Boolean(passkeyObstacle());
    if (!el("authUsernameInput").value && account) el("authUsernameInput").value = account.username;
    if (message) showAuthError(message);
    focusUnlockField();
  }

  function showLockScreen() {
    const account = lastAccount(), obstacle = passkeyObstacle();
    if (!account || !(account.pin || account.passkey)) return showPassword();
    showAuthView("authQuickContainer");
    showQuickError("");
    el("quickUnlockUser").textContent = account.username;
    el("quickPinForm").hidden = !account.pin;
    el("btnQuickPasskey").hidden = !account.passkey || Boolean(obstacle);
    el("btnQuickPasskey").className = account.pin ? "btn-secondary btn-block" : "btn-primary btn-block";
    el("quickPasskeyNote").hidden = !(account.passkey && obstacle);
    if (obstacle) el("quickPasskeyNote").textContent = obstacleText(obstacle);
    el("quickPinInput").value = "";
    focusUnlockField();
  }

  function deviceLabel() {
    const agent = navigator.userAgent;
    const browser = [["Edg/", "Edge"], ["OPR/", "Opera"], ["Firefox/", "Firefox"], ["Chrome/", "Chrome"], ["Safari/", "Safari"]].find(([mark]) => agent.includes(mark));
    const system = [["Android", "Android"], ["iPhone", "iPhone"], ["iPad", "iPad"], ["Windows", "Windows"], ["Mac OS", "macOS"], ["Linux", "Linux"]].find(([mark]) => agent.includes(mark));
    return [browser?.[1], system?.[1]].filter(Boolean).join(" · ") || "Browser";
  }

  function openSetup(kind) {
    setupKind = kind;
    el("quickSetupForm").reset();
    showSetupError("");
    el("quickSetupTitle").textContent = t(`quick_setup_title_${kind}`);
    el("quickSetupIntro").textContent = t(`quick_setup_intro_${kind}`);
    el("quickSetupPinFields").hidden = kind !== "pin";
    el("quickSetupTotpGroup").hidden = !account2faEnabled;
    openModal("quickSetupModal");
  }

  function showSetupError(text, code) {
    if (code === "totp_required") el("quickSetupTotpGroup").hidden = false;
    showBannerMsg("quickSetupError", text);
  }

  /** Adding a way in needs the master password again, and 2FA when it is on. */
  async function ownerProof() {
    const password = el("quickSetupPassword").value;
    if (!password) throw new UnlockProblem("password_missing");
    const pre = await post("/api/auth/zk/prelogin", { username: currentUsername });
    return {
      auth_proof: await Au1Crypto.deriveAuthProofBase64(password, pre.auth_salt_base64, pre.kdf_iterations),
      totp_code: el("quickSetupTotp").value.trim(),
    };
  }

  function submitSetup(event) {
    event.preventDefault();
    return attempt(el("btnQuickSetupSave"), showSetupError, async () => {
      await (setupKind === "pin" ? enrollPin() : enrollPasskey());
      closeModal("quickSetupModal");
      showToast(t(`quick_setup_done_${setupKind}`));
      await renderMethods();
    });
  }

  function checkedPin() {
    const pin = el("quickSetupPin").value;
    if (!PIN_FORMAT.test(pin)) throw new UnlockProblem("pin_format");
    if (new Set(pin).size === 1 || "01234567890123 98765432109876".includes(pin)) throw new UnlockProblem("pin_weak");
    if (pin !== el("quickSetupPinConfirm").value) throw new UnlockProblem("pin_mismatch");
    return pin;
  }

  async function enrollPin() {
    const same = sessionGuard(), vaultKey = activeVaultKeyB64, pin = checkedPin();
    const kept = {
      salt: encode(Au1Crypto.randomBytes(16)), secret: encode(Au1Crypto.randomBytes(32)), iterations: Au1Crypto.DEFAULT_KDF_ITERATIONS,
    };
    const [owner, secret] = await Promise.all([ownerProof(), pinSecret(pin, kept)]);
    const proof = same(await pinProof(secret));
    const enrolled = await post("/api/unlock/pin/enroll", { ...owner, pin_proof: proof, label: deviceLabel() });
    const wrapped = same(await wrapVaultKey(vaultKey, await pinWrapKey(secret, enrolled.server_share)));
    const replaced = readStore().accounts[activeAccountId]?.pin;
    remember(activeAccountId, currentUsername, { pin: { id: enrolled.id, ...kept, wrapped } });
    if (replaced) await post("/api/unlock/remove", { id: replaced.id }).catch(() => {});
  }

  async function enrollPasskey() {
    const same = sessionGuard(), vaultKey = activeVaultKeyB64;
    const options = await post("/api/unlock/passkey/register-options", same(await ownerProof()));
    const { credential, secret } = await createPasskey(options);
    const wrapped = same(await wrapVaultKey(vaultKey, await derive(secret, "au1-passkey-wrap-v1")));
    await post("/api/unlock/passkey/register", {
      challenge: options.challenge, credential_id: encode(credential.rawId), client_data: encode(credential.response.clientDataJSON),
      authenticator_data: encode(credential.response.getAuthenticatorData()), public_key: encode(credential.response.getPublicKey()),
      wrapped_key: wrapped, label: deviceLabel(),
    });
    remember(activeAccountId, currentUsername, { passkey: true });
  }

  async function fetchMethods() {
    const res = await fetch("/api/unlock/methods", { headers: getAuthHeaders() });
    if (!res.ok) throw new UnlockProblem("failed");
    return (await res.json()).methods;
  }

  /** After unlocking: offer this account next time, and drop the methods the server no longer accepts. */
  async function forgetEndedMethods() {
    const accountId = activeAccountId, store = readStore();
    if (!accountId) return;
    store.last = accountId;
    localStorage.setItem(STORE, JSON.stringify(store));
    const methods = await fetchMethods().catch(() => null);
    const account = readStore().accounts[accountId];
    if (!methods || !account || activeAccountId !== accountId) return;
    const pin = methods.some(m => m.id === account.pin?.id) ? account.pin : undefined;
    remember(accountId, account.username, { pin, passkey: account.passkey && methods.some(m => m.kind === "passkey") });
  }

  async function renderMethods() {
    const same = sessionGuard(), obstacle = passkeyObstacle();
    el("btnAddPasskey").disabled = Boolean(obstacle);
    el("passkeySupportNote").hidden = !obstacle;
    if (obstacle) el("passkeySupportNote").textContent = obstacleText(obstacle);
    const methods = activeSessionToken ? same(await fetchMethods().catch(() => [])) : [];
    const here = readStore().accounts[activeAccountId]?.pin?.id;
    el("btnAddPin").textContent = t(methods.some(m => m.id === here) ? "quick_change_pin" : "quick_add_pin");
    el("quickUnlockEmpty").hidden = methods.length > 0;
    el("quickUnlockList").replaceChildren(...methods.map(method => {
      const row = document.createElement("li"), text = document.createElement("div"), name = document.createElement("strong");
      const detail = document.createElement("span"), button = document.createElement("button");
      const day = seconds => new Date(seconds * 1000).toLocaleDateString(currentLang === "th" ? "th-TH" : "en-GB", { dateStyle: "medium" });
      row.className = "row";
      row.dataset.methodKind = method.kind;
      text.className = "row-text";
      name.textContent = [t(`quick_kind_${method.kind}`), method.label].filter(Boolean).join(" · ");
      detail.textContent = [
        method.id === here && t("quick_this_browser"), t("quick_added", { date: day(method.created_at) }),
        method.last_used_at && t("quick_last_used", { date: day(method.last_used_at) }),
      ].filter(Boolean).join(" · ");
      Object.assign(button, { type: "button", className: "btn-secondary btn-sm btn-danger-text", textContent: t("remove") });
      button.setAttribute("aria-label", `${t("remove")} ${name.textContent}`);
      button.dataset.removeMethod = method.id;
      text.append(name, detail);
      row.append(text, button);
      return row;
    }));
  }

  async function removeMethod(id) {
    try {
      await post("/api/unlock/remove", { id });
      showToast(t("quick_removed"));
    } catch (problem) {
      showToast(problem.message);
    }
    await forgetEndedMethods();
    await renderMethods();
  }

  /** Signing out of this browser also ends its PIN. Locking does not. */
  async function signOut() {
    const accountId = activeAccountId, pin = readStore().accounts[accountId]?.pin;
    if (pin) await post("/api/unlock/remove", { id: pin.id }).catch(() => {});
    if (accountId) forgetAccount(accountId);
  }

  document.addEventListener("DOMContentLoaded", () => {
    el("quickPinForm").addEventListener("submit", unlockWithPin);
    el("quickSetupForm").addEventListener("submit", submitSetup);
    for (const id of ["btnQuickPasskey", "btnSignInPasskey"]) el(id).addEventListener("click", () => unlockWithPasskey(el(id)));
    el("btnQuickUsePassword").addEventListener("click", () => showPassword());
    el("btnUsePin").addEventListener("click", showLockScreen);
    el("btnAddPin").addEventListener("click", () => openSetup("pin"));
    el("btnAddPasskey").addEventListener("click", () => openSetup("passkey"));
    el("quickUnlockList").addEventListener("click", e => {
      const id = e.target.closest("button")?.dataset.removeMethod;
      if (id) removeMethod(id);
    });
  });

  return { showLockScreen, showPassword, renderMethods, forgetEndedMethods, forgetAccount, signOut };
})();
