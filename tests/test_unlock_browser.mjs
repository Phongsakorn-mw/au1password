// PIN and passkey unlock in the web vault, with a virtual authenticator.
// usage: node tests/test_unlock_browser.mjs [--root <checkout>] [--only <text>]
import crypto from "node:crypto";
import { PASSWORD, assert, runChecks, totp, until } from "./support/browser.mjs";

const PIN = "7391540862";

async function vault(world, { user = "alice", items = ["Bank"], host = "localhost" } = {}) {
  const server = await world.server(), profile = await world.browser.profile();
  const page = await profile.open(server.url.replace("localhost", host));
  await page.register(user);
  for (const title of items) await page.addItem(title);
  return { server, profile, page };
}

async function setPin(page, pin = PIN, { totp } = {}) {
  await page.openSettings();
  await page.click("#btnAddPin");
  await page.fill("#quickSetupPassword", PASSWORD);
  await page.fill("#quickSetupPin", pin);
  await page.fill("#quickSetupPinConfirm", pin);
  if (totp) await page.fill("#quickSetupTotp", totp);
  await page.click("#btnQuickSetupSave");
}

async function addPasskey(page) {
  await page.openSettings();
  await page.click("#btnAddPasskey");
  await page.fill("#quickSetupPassword", PASSWORD);
  await page.click("#btnQuickSetupSave");
}

async function withPin(world, options) {
  const opened = await vault(world, options);
  await setPin(opened.page);
  await opened.page.waitVisible("#quickUnlockList [data-method-kind='pin']", 20000);
  await opened.page.click("#settingsModal .modal-header button");
  return opened;
}

async function withPasskey(world) {
  const opened = await vault(world);
  await opened.page.addAuthenticator();
  await addPasskey(opened.page);
  await opened.page.waitVisible("#quickUnlockList [data-method-kind='passkey']", 20000);
  await opened.page.click("#settingsModal .modal-header button");
  return opened;
}

async function lock(page) {
  await page.click("[onclick='lockVault()']");
  await page.waitVisible("#unlockModal");
}

async function enterPin(page, pin) {
  await page.fill("#quickPinInput", pin);
  await page.press("Enter");
}

const unlocked = (page, how) => page.waitFor("!isVaultLocked()", `unlock with ${how}`, 20000);

const CHECKS = [
  ["U1 set a PIN, lock, reload, unlock with it, then edit and save", async world => {
    const { page } = await withPin(world);
    await lock(page);
    await page.reload();
    await enterPin(page, PIN);
    await unlocked(page, "the PIN");
    assert.deepEqual(await page.titles(), ["Bank"]);
    await page.addItem("Added after the PIN");
    await lock(page);
    await enterPin(page, PIN);
    await unlocked(page, "the PIN a second time");
    assert.deepEqual(await page.titles(), ["Added after the PIN", "Bank"]);
  }],

  ["U1 the master password still works next to a PIN", async world => {
    const { page } = await withPin(world);
    await lock(page);
    await page.click("#btnQuickUsePassword");
    await page.signIn("alice");
    assert.deepEqual(await page.titles(), ["Bank"]);
  }],

  ["U2 five wrong PINs end the PIN, across reloads and for direct API calls", async world => {
    const { page, server } = await withPin(world);
    await lock(page);
    const stored = await page.eval("JSON.stringify(localStorage)");
    for (let attempt = 1; attempt <= 5; attempt++) {
      if (attempt === 3) await page.reload();
      await enterPin(page, `00000${attempt}`);
      if (attempt < 5) await page.waitText("#quickUnlockError", new RegExp(`\\b${5 - attempt}\\b`));
    }
    await page.waitVisible("#masterPasswordInput");
    await page.waitText("#unlockModal", /master password/i);
    await page.reload();
    await page.waitVisible("#masterPasswordInput");
    assert.equal(await page.visible("#quickPinInput"), false, "the PIN is offered again after a reload");
    await page.eval(`Object.entries(JSON.parse(${JSON.stringify(stored)})).forEach(([k, v]) => localStorage.setItem(k, v))`);
    await page.reload();
    await enterPin(page, PIN);
    await page.waitVisible("#masterPasswordInput");
    assert.equal(await page.eval("isVaultLocked()"), true, "putting the browser data back revived the PIN");
    await page.signIn("alice");
    assert.deepEqual(await page.titles(), ["Bank"]);
  }],

  ["U3 add a passkey, lock, reload, unlock with it, then edit and save", async world => {
    const { page } = await withPasskey(world);
    await lock(page);
    await page.reload();
    await page.waitVisible("#btnQuickPasskey");
    await page.click("#btnQuickPasskey");
    await unlocked(page, "the passkey");
    await page.addItem("Added after the passkey");
    assert.deepEqual(await page.titles(), ["Added after the passkey", "Bank"]);
  }],

  ["U3 a removed passkey no longer unlocks", async world => {
    const { page } = await withPasskey(world);
    await page.openSettings();
    await page.click("#quickUnlockList [data-method-kind='passkey'] [data-remove-method]");
    await page.waitGone("#quickUnlockList [data-method-kind='passkey']");
    await page.click("#settingsModal .modal-header button");
    await lock(page);
    await page.waitVisible("#masterPasswordInput");
    await page.click("#btnSignInPasskey");
    await page.waitText("#unlockModal", /removed|no longer/i);
    assert.equal(await page.eval("isVaultLocked()"), true);
    await page.signIn("alice");
  }],

  ["U3 an address that cannot use passkeys says so and offers a PIN", async world => {
    const { page } = await vault(world, { host: "127.0.0.1" });
    await page.openSettings();
    await page.waitText("#passkeySupportNote", /localhost/);
    assert.equal(await page.eval("document.getElementById('btnAddPasskey').disabled"), true);
    await page.click("#settingsModal .modal-header button");
    await setPin(page);
    await page.waitVisible("#quickUnlockList [data-method-kind='pin']", 20000);
  }],

  ["U3 a passkey without key protection (PRF) is refused with a way out", async world => {
    const { page } = await vault(world);
    await page.addAuthenticator({ prf: false });
    await addPasskey(page);
    await page.waitText("#quickSetupError", /PIN/, 20000);
    const { methods } = await page.eval(`fetch("/api/unlock/methods", { headers: getAuthHeaders() }).then(r => r.json())`);
    assert.deepEqual(methods, []);
  }],

  ["U4 no request, database or log contains the PIN, master password or vault key", async world => {
    const { page, server } = await withPin(world, { host: "localhost" });
    await page.addAuthenticator();
    await addPasskey(page);
    await page.waitVisible("#quickUnlockList [data-method-kind='passkey']", 20000);
    const key = Buffer.from(await page.eval("activeVaultKeyB64"), "base64");
    await page.click("#settingsModal .modal-header button");
    await lock(page);
    await enterPin(page, "0000000000");
    await page.waitText("#quickUnlockError", /4/);
    await enterPin(page, PIN);
    await unlocked(page, "the PIN");
    await lock(page);
    await page.click("#btnQuickPasskey");
    await unlocked(page, "the passkey");

    const secrets = { PIN, "master password": PASSWORD, "vault key (hex)": key.toString("hex"), "vault key (base64)": key.toString("base64").slice(0, 42), "vault key (base64url)": key.toString("base64url") };
    const sent = page.requests.map(r => ({ file: `${r.method} ${r.url}`, text: r.url + JSON.stringify(r.headers) + r.body }));
    assert.ok(sent.some(r => r.file.includes("/api/unlock/pin")) && sent.some(r => r.file.includes("/api/unlock/passkey")), "no unlock request was captured");
    const written = server.written();
    assert.ok(written.some(f => f.file === "au1password.db" && f.text.length > 10000), "the database was not read");
    for (const { file, text } of [...sent, ...written]) {
      for (const [name, value] of Object.entries(secrets)) {
        for (const form of [value, encodeURIComponent(value), Buffer.from(value).toString("base64").replace(/=+$/, "")]) {
          assert.ok(!text.includes(form), `${file} contains the ${name}`);
        }
      }
    }
    const local = await page.eval("JSON.stringify(localStorage)");
    for (const [name, value] of Object.entries(secrets)) assert.ok(!local.includes(value), `localStorage contains the ${name}`);
  }],

  ["U4 a PIN set-up that is under way never takes the next person's key", async world => {
    const { server, page } = await vault(world);
    const bob = await (await world.browser.profile()).open(server.url);
    await bob.register("bob");
    await page.eval(`{ const send = window.fetch; window.fetch = async (url, options) => {
      const res = await send(url, options);
      if (url === "/api/unlock/pin/enroll") await new Promise(go => { window.__release = go; });
      return res;
    }; }`);
    await setPin(page);
    await page.waitFor("window.__release", "the answer to the set-up", 20000);
    await page.eval("lockVault()");
    await page.signIn("bob");
    await page.eval("window.__release()");
    await new Promise(r => setTimeout(r, 1500));
    const kept = await page.eval(`Object.values(JSON.parse(localStorage.getItem("au1_quick_unlock")).accounts).filter(a => a.pin).map(a => a.username)`);
    assert.deepEqual(kept, [], "one person's PIN now opens the next person's vault key");
  }],

  ["S1 a PIN that is still being checked does not open over the next person's vault", async world => {
    const { server, page } = await withPin(world);
    const bob = await (await world.browser.profile()).open(server.url);
    await bob.register("bob");
    await bob.addItem("Bob's item");
    await lock(page);
    await page.hold("crypto.subtle", "deriveBits");
    await enterPin(page, PIN);
    await page.waitFor("window.__holding", "the PIN to be checked");
    await page.click("#btnQuickUsePassword");
    await page.signIn("bob");
    await page.release();
    await new Promise(r => setTimeout(r, 2500));
    assert.deepEqual([await page.eval("currentUsername"), await page.titles()], ["bob", ["Bob's item"]], "the vault on screen was replaced");
  }],

  ["S1 a password sign-in that finishes late does not open over the next person's vault", async world => {
    const { server, page } = await withPin(world);
    const bob = await (await world.browser.profile()).open(server.url);
    await bob.register("bob");
    await bob.addItem("Bob's item");
    await lock(page);
    await page.click("#btnQuickUsePassword");
    await page.hold("Au1Crypto", "decryptVaultEnvelope");
    await page.fill("#authUsernameInput", "bob");
    await page.fill("#masterPasswordInput", PASSWORD);
    await page.press("Enter");
    await page.waitFor("window.__holding", "bob's vault to be opened");
    await page.click("#btnUsePin");
    await enterPin(page, PIN);
    await unlocked(page, "alice's PIN");
    await page.release();
    await new Promise(r => setTimeout(r, 1500));
    assert.equal(await page.eval("isVaultLocked()"), false, "alice was signed out by it");
    assert.deepEqual([await page.eval("currentUsername"), await page.titles()], ["alice", ["Bank"]], "the vault on screen was replaced");
  }],

  ["S1 a late password sign-in with 2FA leaves no password or question in the next person's page", async world => {
    const { server, page } = await withPin(world);
    const bob = await (await world.browser.profile()).open(server.url);
    await bob.register("bob");
    await bob.enable2fa();
    await lock(page);
    await page.click("#btnQuickUsePassword");
    await page.hold("Au1Crypto", "deriveAuthProofBase64");
    await page.fill("#authUsernameInput", "bob");
    await page.fill("#masterPasswordInput", PASSWORD);
    await page.press("Enter");
    await page.waitFor("window.__holding", "bob's password to be checked");
    await page.click("#btnUsePin");
    await enterPin(page, PIN);
    await unlocked(page, "alice's PIN");
    await page.release();
    await new Promise(r => setTimeout(r, 2000));
    assert.deepEqual(await page.eval(`[pending2faPassword, pending2faTempToken, pending2faUsername, getComputedStyle(document.getElementById("auth2faPromptContainer")).display]`),
      [null, null, null, "none"], "bob's sign-in is waiting in alice's page");
    assert.deepEqual([await page.eval("currentUsername"), await page.titles()], ["alice", ["Bank"]]);
  }],

  ["S1 signing out empties the list of sign-in methods", async world => {
    const { page } = await withPin(world);
    await page.click("#btnLogoutUser");
    await page.waitVisible("#unlockModal");
    assert.equal(await page.eval(`document.getElementById("quickUnlockList").textContent`), "");
  }],

  ["U5 changing the master password ends the PIN and the passkey", async world => {
    const { page } = await withPin(world);
    await page.addAuthenticator();
    await addPasskey(page);
    await page.waitVisible("#quickUnlockList [data-method-kind='passkey']", 20000);
    await page.click("#settingsModal .modal-header button");
    const changed = await page.eval(`(async () => {
      const pre = await fetch("/api/auth/zk/prelogin", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify({ username: "alice" }) }).then(r => r.json());
      const old_proof = await Au1Crypto.deriveAuthProofBase64(${JSON.stringify(PASSWORD)}, pre.auth_salt_base64, pre.kdf_iterations);
      const salt = Au1Crypto.bytesToBase64(Au1Crypto.randomBytes(32));
      const created = await Au1Crypto.createEmptyEncryptedVault("a brand new master password", 600000);
      const res = await fetch("/api/auth/zk/change-password", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify({
        current_auth_proof_base64: old_proof, old_auth_proof_base64: old_proof, new_auth_salt_base64: salt, new_kdf_iterations: 600000, kdf_iterations: 600000,
        new_auth_proof_base64: await Au1Crypto.deriveAuthProofBase64("a brand new master password", salt, 600000),
        envelope: created.envelope, new_envelope: created.envelope, expected_etag: activeVaultEtag }) });
      return [res.status, await res.text()];
    })()`);
    assert.equal(changed[0], 200, changed[1]);
    await page.reload();
    await page.waitVisible("#unlockModal");
    await enterPin(page, PIN);
    await page.waitVisible("#masterPasswordInput");
    assert.equal(await page.eval("isVaultLocked()"), true, "the old PIN still unlocks");
    await page.click("#btnSignInPasskey");
    await page.waitText("#unlockModal", /removed|no longer/i);
    await page.signIn("alice", "a brand new master password");
  }],

  ["U5 recovering the account ends the PIN", async world => {
    const server = await world.server(), profile = await world.browser.profile(), page = await profile.open(server.url);
    await page.click("#tabAuthRegister");
    await page.fill("#authUsernameInput", "alice");
    await page.fill("#masterPasswordInput", PASSWORD);
    await page.fill("#confirmPasswordInput", PASSWORD);
    await page.click("#regWithRecoveryCheck");
    const key = await until(() => page.eval("document.getElementById('regRecoveryKeyDisplay').value"), "a recovery key");
    await page.click("#regRecoverySavedChk");
    await page.fill("#regRecoveryVerifyInput", key);
    await page.click("#btnSubmitUnlock");
    await unlocked(page, "sign-up");
    await setPin(page);
    await page.waitVisible("#quickUnlockList [data-method-kind='pin']", 20000);
    await page.click("#settingsModal .modal-header button");
    await lock(page);
    await page.click("#btnQuickUsePassword");
    await page.click("#btnOpenAccountRecovery");
    await page.fill("#recUsernameInput", "alice");
    await page.fill("#recRecoveryKeyInput", key);
    await page.click("#btnStartRecoveryVerify");
    await page.waitVisible("#recNewPasswordInput", 20000);
    await page.fill("#recNewPasswordInput", "a brand new master password");
    await page.fill("#recConfirmPasswordInput", "a brand new master password");
    await page.click("#recNewKeySavedChk");
    await page.fill("#recNewKeyVerifyInput", await page.eval("document.getElementById('recNewKeyDisplay').value"));
    await page.click("#btnCompleteRecovery");
    await unlocked(page, "recovery");
    await lock(page);
    await page.waitVisible("#masterPasswordInput");
    assert.equal(await page.visible("#quickPinInput"), false, "the PIN from before the recovery is still offered");
  }],

  ["U6 an account with 2FA needs its code before a PIN or passkey is set up", async world => {
    const { page } = await vault(world);
    await page.addAuthenticator();
    const secret = await page.enable2fa();
    await setPin(page);
    await page.waitVisible("#quickSetupTotp", 20000);
    await page.fill("#quickSetupTotp", "000000");
    await page.click("#btnQuickSetupSave");
    await page.waitText("#quickSetupError", /code/i, 20000);
    const methods = () => page.eval(`fetch("/api/unlock/methods", { headers: getAuthHeaders() }).then(r => r.json()).then(r => r.methods.map(m => m.kind))`);
    assert.deepEqual(await methods(), [], "a method was set up without the code");
    await page.fill("#quickSetupTotp", totp(secret));
    await page.click("#btnQuickSetupSave");
    await page.waitVisible("#quickUnlockList [data-method-kind='pin']", 20000);
    assert.deepEqual(await methods(), ["pin"]);
  }],

  ["U6 a page from before 2FA was turned on is signed out instead of setting a PIN", async world => {
    const { server, page } = await vault(world);
    const elsewhere = await (await world.browser.profile()).open(server.url);
    await elsewhere.signIn("alice");
    await elsewhere.enable2fa();
    await setPin(page);
    await page.waitVisible("#masterPasswordInput", 20000);
    assert.equal(await page.eval("isVaultLocked()"), true);
    assert.deepEqual(await elsewhere.eval(`fetch("/api/unlock/methods", { headers: getAuthHeaders() }).then(r => r.json()).then(r => r.methods)`), []);
  }],
];

await runChecks("PIN and passkey in Chromium", CHECKS);
