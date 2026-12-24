// The extension popup and the extension's part in passkeys, in real Chromium with the real extension loaded.
//   node tests/test_popup_browser.mjs [--root <repo>] [--only <text>] [--shots <dir>]
import path from "node:path";
import { Browser, PASSWORD, assert, root, runChecks, until } from "./support/browser.mjs";
import { inspect } from "./support/layout.mjs";

const REPO = "alice/au1password-vault";
const SHOTS = process.argv.includes("--shots") ? path.resolve(process.argv[process.argv.indexOf("--shots") + 1]) : null;
const EXTENSION = path.join(root(), "extension");
const ITEMS = [
  { id: "bank", type: "login", title: "Krungthai Business Online Banking for Companies", username: "somchai.wattanapanich@example-company.co.th", password: "same-Password-12", url: "https://business.example-bank.co.th/login", totp: "JBSWY3DPEHPK3PXP", favorite: true, updated_at: 5 },
  { id: "shop", type: "login", title: "Shop", username: "somchai", password: "same-Password-12", url: "https://shop.example.com", updated_at: 4 },
  { id: "card", type: "card", title: "Visa", cardNumber: "4111111111111111", updated_at: 3 },
  { id: "note", type: "note", title: "Wi-Fi at the office", notes: "Network: guest", updated_at: 2 },
];
const OWN_TEXT = JSON.stringify(ITEMS);

/** Someone with the web vault and the extension in one browser. The popup is signed in when password is given. */
async function person(world, { lang = "en", theme = "", signIn = true, items = [] } = {}) {
  const github = await world.github(), server = await world.server({ github });
  const browser = await Browser.withExtension(EXTENSION);
  world.after(() => browser.close());
  const web = await browser.open(server.url);
  await web.register("alice");
  if (items.length) await web.eval(`(async () => { vaultItems.push(...${JSON.stringify(items)}); await saveVaultItems(); })()`);

  const popup = await browser.open(await browser.extensionPage(EXTENSION, "popup/popup.html"), { width: 380, height: 600 });
  await popup.eval(`localStorage.setItem("au1_ext_lang", "${lang}"); localStorage.setItem("au1_ext_theme", "${theme}")`);
  await popup.reload();
  await popup.click("#btnToggleLockedServerSwitch");
  await popup.fill("#lockedServerUrlInput", server.url);
  await popup.click("#btnLockedSaveServerUrl");
  await popup.waitText("#currentServerLabel", new RegExp(server.url));
  if (signIn) await unlock(popup);
  const api = (route, body) => web.eval(`fetch("${route}", { method: "${body ? "POST" : "GET"}", headers: getAuthHeaders(), body: ${body ? JSON.stringify(JSON.stringify(body)) : "undefined"} }).then(r => r.json())`);
  const connect = async mode => {
    await web.connectGitHub(browser, github, "alice");
    await web.waitVisible("#syncConnected");
    await web.click("#syncHubModal .modal-header button");
    await api("/api/sync/config", { sync_mode: mode, conflict_policy: "prompt" });
  };
  return { github, server, browser, web, popup, api, connect };
}

async function unlock(popup) {
  await popup.fill("#popupUsername", "alice");
  await popup.fill("#popupMasterPass", PASSWORD);
  await popup.press("Enter");
  await popup.waitVisible("#tabVault", 20000);
}

const openTab = (popup, tab) => popup.click(`.tab-btn[data-tab="${tab}"]`);

const checks = [
  ["S6 popup: the sync tab tells the real state, from not connected to sent and failed", async world => {
    const { github, web, popup, connect } = await person(world);
    await openTab(popup, "sync");
    await popup.waitText("#syncStatusBadge", /^Not connected$/);
    assert.equal(await popup.visible("#btnSyncPush"), false, "nothing can be sent before GitHub is connected");
    assert.doesNotMatch(await popup.text("#tabSync"), /automatic/i);

    await connect("manual");
    await web.addItem("Mail");
    await popup.reload();
    await popup.waitVisible("#tabVault");
    await openTab(popup, "sync");
    await popup.waitText("#syncStatusBadge", /^Not sent yet$/);
    await popup.waitText("#syncModeVal", /Only when I press Send/);
    await popup.waitText("#syncTargetFolder", new RegExp(REPO));
    await popup.click("#btnSyncPush");
    await popup.waitText("#syncStatusBadge", /^Synced$/);
    assert.equal(await github.pushes(), 1);

    await github.admin("revoke-token", { login: "alice" });
    await web.addItem("Bank");
    await popup.click("#btnSyncPush");
    await popup.waitText("#syncStatusBadge", /^Sync failed$/);
    await popup.waitText("#syncStatusSubtitle", /no longer accepts/);
  }],

  ["S5 popup: a damaged cloud file is refused and the vault stays", async world => {
    const { github, web, popup, api, connect } = await person(world, { items: ITEMS });
    await connect("manual");
    await api("/api/sync/push", {});
    const file = JSON.parse(await github.read(REPO));
    const flipped = file.ciphertext_base64.startsWith("A") ? "B" : "A";
    await github.admin("write", { repo: REPO }, JSON.stringify({ ...file, ciphertext_base64: flipped + file.ciphertext_base64.slice(1) }));
    const before = await api("/api/vault/blob");
    await popup.reload();
    await popup.waitVisible("#tabVault");
    await openTab(popup, "sync");
    await popup.click("#btnSyncPull");
    await popup.waitText("#syncFeedbackBox", /Not finished/);
    assert.deepEqual(await api("/api/vault/blob"), before);
    assert.equal(await web.eval("vaultItems.length"), ITEMS.length);
  }],

  ["S5 popup: a cloud file that opens but holds no vault is refused", async world => {
    const { github, web, popup, api, connect } = await person(world, { items: ITEMS });
    await connect("manual");
    await api("/api/sync/push", {});
    const before = await api("/api/vault/blob");
    const file = await web.eval(`Au1Crypto.encryptVaultEnvelope({ version: 1, items: "damaged" }, activeVaultKey, activeVaultEnvelope.kdf).then(JSON.stringify)`);
    await github.admin("write", { repo: REPO }, file);
    await openTab(popup, "sync");
    await popup.click("#btnSyncPull");
    await popup.waitText("#syncFeedbackBox", /Not finished/);
    assert.deepEqual(await api("/api/vault/blob"), before, "the stored vault was replaced");
  }],

  ["S1 popup: locking leaves no repository or state of the account in the popup", async world => {
    const { popup, api, connect } = await person(world);
    await connect("manual");
    await api("/api/sync/push", {});
    await openTab(popup, "sync");
    await popup.waitText("#syncTargetFolder", new RegExp(REPO));
    await popup.waitText("#syncStatusBadge", /^Synced$/);
    await popup.click("#btnSyncPush");
    await popup.waitVisible("#syncFeedbackBox");
    await popup.click("#btnQuickLock");
    await popup.waitVisible("#lockedView");
    assert.equal(await popup.eval(`document.getElementById("syncFeedbackBox").style.display`), "none", "the result of the last person's sync is still there");
    const left = await popup.eval(`["syncTargetFolder", "syncStatusBadge", "headerSyncText", "syncLastTimestamp", "syncModeVal"].map(id => document.getElementById(id).textContent)`);
    assert.deepEqual(left, ["–", "Not connected", "Not connected", "Never", "–"]);
  }],

  ["U6 popup: a sign-in from before 2FA was turned on cannot set a PIN", async world => {
    const { web, popup } = await person(world, { items: ITEMS });
    await web.enable2fa();
    await openTab(popup, "settings");
    await popup.fill("#inputPinNew", "482913");
    await popup.fill("#inputPinConfirm", "482913");
    await popup.click("#btnSavePin");
    await popup.waitVisible("#lockedView");
    assert.equal(await popup.visible("#pinUnlockBox"), false, "the PIN was set");
    await popup.waitText("#popupUnlockError", /expired/i);
  }],

  ["U3 a passkey made for the web vault works with the extension installed", async world => {
    const { web } = await person(world);
    await web.addAuthenticator();
    await web.openSettings();
    await web.click("#btnAddPasskey");
    await web.fill("#quickSetupPassword", PASSWORD);
    await web.click("#btnQuickSetupSave");
    await web.waitVisible("[data-method-kind='passkey']", 20000);
    await web.eval("closeModal('settingsModal'); lockVault()");
    await web.waitVisible("#btnQuickPasskey");
    await web.click("#btnQuickPasskey");
    await web.waitFor("!isVaultLocked()", "unlock with the passkey", 20000);
  }],

  ["I2 popup: unlock, change an item, save and send it with the keyboard only", async world => {
    const { github, popup, connect } = await person(world, { signIn: false, items: ITEMS });
    await connect("manual");
    await popup.tabTo("#popupUsername");
    await popup.type("alice");
    await popup.tabTo("#popupMasterPass");
    await popup.type(PASSWORD);
    await popup.press("Enter");
    await popup.waitVisible(".item-card", 20000);
    await popup.tabTo(".item-card .btn-edit-item");
    await popup.press("Enter");
    await popup.waitVisible("#itemEditDrawer");
    await popup.tabTo("#editFolder");
    await popup.type("Finance");
    await popup.tabTo("#btnDrawerSave");
    await popup.press("Enter");
    await popup.waitGone("#itemEditDrawer");
    await popup.waitVisible(".item-card");
    await popup.tabTo('.tab-btn[data-tab="sync"]');
    await popup.press("Enter");
    await popup.waitText("#syncStatusBadge", /^Not sent yet$/);
    await popup.tabTo("#btnSyncPush");
    await popup.press("Enter");
    await popup.waitText("#syncStatusBadge", /^Synced$/);
    assert.equal(await github.pushes(), 1);
    assert.deepEqual(popup.problems, []);
  }],
];

for (const lang of ["en", "th"]) for (const theme of ["dark", "light"]) {
  checks.push([`I1 popup ${lang}-${theme}: every screen fits, nothing overlaps, no console errors`, async world => {
    const { github, web, popup, api, connect } = await person(world, { lang, theme, signIn: false, items: ITEMS });
    const findings = [];
    let screens = 0;
    const look = async name => {
      screens += 1;
      await popup.eval("new Promise(done => requestAnimationFrame(() => setTimeout(done, 60)))");
      if (SHOTS) await popup.screenshot(path.join(SHOTS, `popup-${lang}-${theme}`, `${String(screens).padStart(2, "0")}-${name}.png`));
      for (const finding of await popup.eval(`(${inspect})(${JSON.stringify(lang)}, ${JSON.stringify(OWN_TEXT)})`)) findings.push(`${name}: ${finding}`);
      for (const problem of popup.problems.splice(0)) findings.push(`${name}: ${problem}`);
    };
    const tab = async (name, state) => {
      await popup.reload();
      await popup.waitVisible("#tabVault");
      await openTab(popup, name);
      if (state) await until(async () => (await api("/api/sync/status")).state === state, `sync state ${state}`);
    };

    await popup.click("#btnToggleLockedServerSwitch");
    await look("sign-in");
    await popup.click("#btnToggleLockedServerSwitch");
    await popup.click("#btnToggleAuthMode");
    await popup.click("#popupRegWithRecoveryChk");
    await popup.waitVisible("#popupRegRecoverySetup");
    await look("create-account");
    await popup.click("#btnToggleAuthMode");
    await popup.click("#btnPopupForgotRecovery");
    await popup.waitVisible("#popupRecoveryView");
    await look("recover-account");
    await popup.click("#btnCancelPopupRecovery");
    await popup.fill("#popupUsername", "alice");
    await popup.fill("#popupMasterPass", "not the password");
    await popup.press("Enter");
    await popup.waitVisible("#popupUnlockError", 20000);
    await look("wrong-password");
    popup.problems.length = 0;
    await popup.fill("#popupMasterPass", PASSWORD);
    await popup.press("Enter");
    await popup.waitVisible(".item-card", 20000);
    await look("vault");
    await popup.fill("#searchInput", "zzz");
    await popup.waitVisible("[data-empty-state]");
    await look("no-results");
    await popup.click("#btnClearSearch");
    await popup.click(".item-card .btn-edit-item");
    await popup.waitVisible("#itemEditDrawer");
    await look("edit-item");
    await popup.click("#btnDrawerDelete");
    await look("delete-asks-first");
    await popup.click("#btnDrawerBack");
    await openTab(popup, "gen");
    await look("generator-thai");
    await popup.click("#tabModeStd");
    await look("generator-random");
    await popup.click("#tabModePin");
    await look("generator-pin");
    await openTab(popup, "settings");
    await popup.choose("#settingAutoLockMins", "custom");
    await look("settings");
    await popup.fill("#inputPinNew", "482913");
    await popup.fill("#inputPinConfirm", "482913");
    await popup.click("#btnSavePin");
    await popup.waitVisible("#btnClearPin");
    await popup.click("#btnPopupEnrollRec");
    await popup.waitVisible("#popupSettingsRecSetupPanel");
    await look("settings-recovery-and-pin");

    await openTab(popup, "sync");
    await look("sync-not-connected");
    await connect("manual");
    await api("/api/sync/push", {});
    await tab("sync", "synced");
    await look("sync-synced");
    const first = await github.read(REPO);
    await web.addItem("Mail");
    await tab("sync", "pending");
    await look("sync-pending");
    await api("/api/sync/push", {});
    await web.addItem("Bank");
    await github.admin("write", { repo: REPO }, first);
    await popup.click("#btnSyncPush");
    await popup.waitVisible("#syncFeedbackBox");
    popup.problems.length = 0;
    await tab("sync", "conflict");
    await look("sync-conflict");

    await popup.click("#btnQuickLock");
    await popup.waitVisible("#pinUnlockBox");
    await look("unlock-pin");
    await popup.type("111111");
    await popup.press("Enter");
    await popup.waitVisible("#pinUnlockError");
    await look("unlock-pin-wrong");
    await popup.click("#btnSwitchToMasterPassword");
    await look("unlock-password");
    assert.equal(findings.length, 0, `${findings.length} findings on ${screens} screens\n${findings.join("\n")}`);
  }]);
}

runChecks("Extension popup in Chromium", checks, { jobs: 4 });
