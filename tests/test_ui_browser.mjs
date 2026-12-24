// Every screen of the web vault, at desktop and phone width, in Thai and English, light and dark; then the keyboard alone.
// usage: node tests/test_ui_browser.mjs [--root <checkout>] [--only <text>] [--shots <directory for screenshots>]
import path from "node:path";
import { PASSWORD, assert, runChecks, until } from "./support/browser.mjs";
import { inspect } from "./support/layout.mjs";

const SHOTS = process.argv.includes("--shots") ? process.argv[process.argv.indexOf("--shots") + 1] : null;
const PIN = "7391540862";
const REPO = "alice/au1password-vault";

const now = Math.floor(Date.now() / 1000);
const login = (id, title, username, password, more = {}) => ({ id, type: "login", title, username, password, created_at: now, updated_at: now, ...more });
const ITEMS = [
  login("bank", "Krungthai Business Online Banking for Companies", "somchai.wattanapanich@example-company.co.th", "Same-password-1!", {
    url: "https://business.example-bank.co.th/login/with/a/very/long/path?session=0123456789", urls: ["https://m.example-bank.co.th"],
    totp: "JBSWY3DPEHPK3PXP", folder: "Finance and accounting 2026", category: "Banking & Finance", favorite: true,
    notes: "Branch code 0123\nAsk the finance team before changing the limit.",
    customFields: [{ label: "Security question", value: "First school", type: "text" }, { label: "PIN", value: "493820", type: "hidden" }],
    attachments: [{ id: "a", name: "account-opening-form-signed-by-everybody.pdf", size: 83211, type: "application/pdf", data: "data:application/pdf;base64,AA==" }],
  }),
  login("shop", "Shop", "somchai.wattanapanich@example-company.co.th", "Same-password-1!", { category: "Shopping" }),
  login("mail", "Mail", "somchai", "short", { folder: "Work" }),
  { id: "card", type: "card", title: "Visa", cardholder: "SOMCHAI WATTANAPANICH", cardNumber: "4111111111111111", cardExp: "12/29", cardCvv: "123", created_at: now, updated_at: now },
  { id: "note", type: "note", title: "Wi-Fi at the office", notes: "Network: guest", created_at: now, updated_at: now },
  { id: "key", type: "passkey", title: "Google", rpId: "google.com", userHandle: "user-handle-0123456789-0123456789-0123456789", created_at: now, updated_at: now },
  login("old", "Old account", "somchai.old", "Another-password-2!", { trashed: true, trashed_at: now }),
];
const OWN_TEXT = JSON.stringify(ITEMS) + ITEMS.map(i => i.notes).join() + "Research and development shared vault";

/** Goes through the screens in the order a person meets them. show(name, fn) opens one, inspects it and closes it. fn may return another tab to look at. */
async function tour(world, page, github, show) {
  const run = code => page.eval(`(async () => { ${code} })()`);
  const close = id => run(`closeModal(${JSON.stringify(id)})`);
  const screen = (name, id, code) => show(name, async () => { await run(code); await page.waitVisible(`#${id}`); }, () => close(id));

  await show("sign-in", () => page.waitVisible("#masterPasswordInput"));
  await show("sign-in-error", async () => {
    await page.fill("#authUsernameInput", "nobody");
    await page.click("#btnSubmitUnlock");
    await page.waitVisible("#unlockError");
  });
  await show("sign-up", async () => {
    await page.click("#tabAuthRegister");
    await run(`document.getElementById("regWithRecoveryCheck").checked = true; await onRegRecoveryToggle();`);
    await page.waitVisible("#regRecoverySetupBox");
  }, () => run(`document.getElementById("regWithRecoveryCheck").checked = false; await onRegRecoveryToggle(); switchAuthTab("login");`));
  await show("recover-account", () => page.click("#btnOpenAccountRecovery"), () => page.click("#btnCancelRecovery"));
  await show("migrate-old-vault", () => page.click("#btnOpenLegacyMigrate"), () => page.click("#btnCancelLegacyMigrate"));
  await page.register("alice");
  await show("vault-empty", () => page.waitVisible("[data-empty-state]"));

  await run(`vaultItems.push(...${JSON.stringify(ITEMS)}); userFolders.push("Finance and accounting 2026", "Work", "Empty"); await saveVaultItems(); updateBadges(); renderFoldersList(); renderVaultItems("");`);
  await show("vault", () => page.waitVisible(".item-entry"));
  for (const id of ["bank", "shop", "card", "note", "key", "old"]) {
    await show(`item-${id}`, async () => { await run(`selectItem("${id}", true);`); await page.waitVisible("#itemDetailPane .detail-hero-card"); }, () => run("closeMobileDetail()"));
  }
  await show("vault-reused", () => run(`filterCategory("reused_passwords", null);`), () => run(`filterCategory("all", null);`));
  await show("vault-select", () => run(`toggleBatchSelectMode(true); toggleSelectItem("bank");`), () => run("toggleBatchSelectMode(false);"));
  await show("vault-no-results", () => run(`renderVaultItems("nothing like this");`), () => run(`renderVaultItems("");`));
  if (await page.eval("innerWidth < 600")) await show("menu", async () => { await run("toggleSidebarDrawer();"); await page.waitVisible(".sidebar-pane.drawer-open"); await new Promise(r => setTimeout(r, 300)); }, () => run("closeSidebarDrawer();"));

  await screen("edit-item", "itemModal", `editItem("bank"); addModalUrlRow(""); addModalCustomFieldRow();`);
  await screen("new-card", "itemModal", `openNewItemModal("card"); document.getElementById("itemTypeSelect").value = "card"; onItemTypeChange();`);
  await screen("generator", "genModal", "openPasswordGeneratorModal();");
  await screen("generator-random", "genModal", `openPasswordGeneratorModal(); setGenMode("std");`);
  for (const tab of ["reused", "users", "weak"]) await screen(`health-${tab}`, "healthModal", `openHealthAuditModal(); switchAuditTab("${tab}");`);
  await screen("folders", "manageFoldersModal", "openManageFoldersModal();");
  await screen("import-export", "importModal", "openImportModal();");
  await show("one-time-link", async () => { await run(`openSendModal("mail");`); await page.waitVisible("#sendModal"); });
  await show("one-time-link-ready", async () => { await page.click("#btnCreateSendLink"); await page.waitVisible("#sendResultContainer"); }, () => close("sendModal"));
  await show("phone", async () => { await run("await openMobileModal();"); await page.waitVisible("#mobileModal"); }, () => close("mobileModal"));
  await screen("extension-help", "extensionModal", "openExtensionModal();");
  await screen("team-new", "createOrgModal", "openCreateOrgModal();");
  await show("team", async () => {
    await run(`openCreateOrgModal(); document.getElementById("createOrgNameInput").value = "Research and development shared vault"; await submitCreateOrganization();`);
    await page.waitVisible("#orgWorkspaceModal");
    await page.waitText("#orgMembersList", /alice/).catch(() => {});
  });
  await show("team-files", () => run(`switchOrgWsTab("files");`));
  await show("team-members", () => run(`switchOrgWsTab("members");`), () => close("orgWorkspaceModal"));

  const sync = (name, prepare) => show(name, async () => { await prepare(); await page.openSync(); }, () => page.click("#syncHubModal .modal-header button"));
  const push = () => run(`await fetch("/api/sync/push", { method: "POST", headers: getAuthHeaders(), body: "{}" });`);
  const state = wanted => until(async () => (await page.eval(`fetch("/api/sync/status", { headers: getAuthHeaders() }).then(r => r.json())`)).state === wanted, `sync state ${wanted}`);
  await sync("sync-not-connected", async () => {});
  let question;
  await show("sync-which-account", async () => {
    question = await page.comeBackFromGitHub(world.profile, github, "alice", world.look);
    await question.waitVisible("#go");
    return question;
  });
  await show("sync-connected", async () => {
    await question.click("#go");
    await page.waitVisible("#syncConnected");
  }, () => page.click("#syncHubModal .modal-header button"));
  await run(`await fetch("/api/sync/config", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify({ sync_mode: "manual", conflict_policy: "prompt" }) });`);
  await push();
  const first = await github.read(REPO);
  await run("await saveVaultItems();");
  await sync("sync-pending", () => state("pending"));
  await push();
  await github.admin("write", { repo: REPO }, first);
  await run("await saveVaultItems();");
  await github.admin("write", { repo: REPO }, first);
  await sync("sync-conflict", async () => {
    await run(`await SyncCenter.push();`);
    await state("conflict");
  });
  await sync("sync-versions", async () => {
    await run(`await SyncCenter.answerConflict("local");`);
    await page.openSync();
    await page.click("#syncVersions summary");
    await page.waitVisible("[data-version-action]");
  });
  await github.admin("write", { repo: REPO }, "not a vault");
  await sync("sync-damaged-file", async () => {
    await run("await SyncCenter.pull();");
    await state("error");
  });
  await github.admin("revoke-token", { login: "alice" });
  await sync("sync-error", async () => {
    await run(`await saveVaultItems(); await fetch("/api/sync/config", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify({ sync_mode: "auto" }) });`);
    await state("error");
  });

  await show("settings", () => page.openSettings());
  await show("settings-recovery", async () => { await run(`await startSettingsRecoveryFlow("enroll");`); await page.waitVisible("#settingsRecoverySetupPanel"); }, () => run("cancelSettingsRecoveryFlow();"));
  await show("pin-setup", async () => { await page.click("#btnAddPin"); await page.waitVisible("#quickSetupModal"); });
  await page.fill("#quickSetupPassword", PASSWORD);
  await page.fill("#quickSetupPin", PIN);
  await page.fill("#quickSetupPinConfirm", PIN);
  await page.click("#btnQuickSetupSave");
  await show("settings-pin-added", () => page.waitVisible("[data-method-kind='pin']", 20000));
  await show("2fa-setup", async () => { await run("await open2faSetupModal();"); await page.waitVisible("#twoFactorQrBox svg"); });
  await run(`document.getElementById("twoFactorVerifyCodeInput").value = (await computeTotp(current2faSecret)).otp; await confirm2faEnable();`);
  await show("settings-backup-codes", async () => { await run("await startBackupCodesStage();"); await page.waitVisible("#settingsBackupStagePanel"); }, () => run("await cancelStagedBackupCodes();"));
  await close("settingsModal");

  await run("lockVault();");
  await show("unlock-pin", () => page.waitVisible("#quickPinInput"));
  await show("unlock-pin-missing", async () => { await page.click("#btnQuickPin"); await page.waitVisible("#quickUnlockError"); });
  await show("unlock-password", async () => { await page.click("#btnQuickUsePassword"); await page.waitVisible("#btnUsePin"); });
  await show("unlock-2fa", async () => {
    await page.fill("#masterPasswordInput", PASSWORD);
    await page.click("#btnSubmitUnlock");
    await page.waitVisible("#auth2faCodeInput", 20000);
  });
  await show("unlock-2fa-backup", async () => { await page.click("#btnToggle2faBackupMode"); await page.waitVisible("#auth2faBackupInput"); });
}

const SIZES = { desktop: { width: 1280, height: 800 }, phone: { width: 390, height: 844 } };
const matrix = [];
for (const [size, box] of Object.entries(SIZES)) for (const lang of ["en", "th"]) for (const theme of ["slate", "light"]) {
  const look = `${size}-${lang}-${theme === "slate" ? "dark" : "light"}`;
  matrix.push([`I1 ${look}: every screen fits, nothing overlaps, no console errors`, async world => {
    const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
    const page = await profile.open(server.url, { ...box, lang, theme });
    const findings = [];
    let screens = 0;
    const show = async (name, open, close) => {
      screens += 1;
      try {
        const other = await open(), seen = other?.screenshot ? other : page;
        await seen.eval("new Promise(done => requestAnimationFrame(() => setTimeout(done, 40)))");
        if (SHOTS) await seen.screenshot(path.join(SHOTS, look, `${String(screens).padStart(2, "0")}-${name}.png`));
        for (const finding of await seen.eval(`(${inspect})(${JSON.stringify(lang)}, ${JSON.stringify(OWN_TEXT)})`)) findings.push(`${name}: ${finding}`);
        for (const problem of [...page.problems.splice(0), ...(seen === page ? [] : seen.problems)]) if (!/status of (40[0-9]|422)/.test(problem)) findings.push(`${name}: ${problem}`);
        await close?.();
      } catch (err) {
        findings.push(`${name}: ${err.message}`);
        throw new Error(`stopped at "${name}" after ${findings.length} findings\n${findings.join("\n")}`);
      }
    };
    await tour({ ...world, profile, look: { ...box, lang, theme } }, page, github, show);
    assert.equal(findings.length, 0, `${findings.length} findings on ${screens} screens\n${findings.join("\n")}`);
  }]);
}

const KEYBOARD = [
  ["I2 keyboard only: sign in, add an item, connect the pill to the Sync Center and send", async world => {
    const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
    const page = await profile.open(server.url);
    await page.register("alice");
    await page.connectGitHub(profile, github, "alice");
    await page.eval(`fetch("/api/sync/config", { method: "POST", headers: getAuthHeaders(), body: '{"sync_mode":"manual"}' })`);
    await page.eval("logoutUser()");
    await page.reload();
    await page.waitVisible("#masterPasswordInput");

    await page.tabTo("#authUsernameInput");
    await page.type("alice");
    await page.press("Tab");
    await page.type(PASSWORD);
    await page.press("Enter");
    await page.waitFor("!isVaultLocked()", "sign-in with the keyboard", 20000);

    await page.tabTo("[onclick='openNewItemModal()']");
    await page.press("Enter");
    await page.waitVisible("#itemModal");
    await page.tabTo("#itemTitleInput");
    await page.type("Typed only");
    await page.tabTo("#itemPasswordInput");
    await page.type("Keyboard-1!");
    await page.tabTo("#btnSaveItemModal");
    await page.press("Enter");
    await page.waitGone("#itemModal");
    assert.deepEqual(await page.titles(), ["Typed only"]);

    await page.tabTo(".item-entry");
    await page.press("Enter");
    await page.waitVisible("#itemDetailPane .detail-hero-card");

    await page.tabTo("#syncStatusPill");
    await page.press("Enter");
    await page.waitVisible("#syncHubModal");
    await page.tabTo("#btnSyncPush");
    await page.press("Enter");
    await until(async () => await github.pushes() === 1, "the push");
    await page.waitText("#syncStatusPill", /synced/i);
    assert.equal(await page.eval(`document.getElementById("syncHubModal").contains(document.activeElement)`), true, "focus left the dialog after sending");
    await page.press("Escape");
    await page.waitGone("#syncHubModal");
    assert.equal(await page.eval("document.activeElement.id"), "syncStatusPill", "focus goes back to where the dialog was opened");
  }],

  ["I2 keyboard only: set a PIN in Settings, lock, and unlock with it", async world => {
    const server = await world.server(), profile = await world.browser.profile();
    const page = await profile.open(server.url);
    await page.register("alice");
    await page.tabTo("[onclick='openSettingsModal()']");
    await page.press("Enter");
    await page.tabTo("#btnAddPin");
    await page.press("Enter");
    await page.waitVisible("#quickSetupModal");
    for (const [id, text] of [["#quickSetupPin", PIN], ["#quickSetupPinConfirm", PIN], ["#quickSetupPassword", PASSWORD]]) {
      await page.tabTo(id);
      await page.type(text);
    }
    await page.press("Enter");
    await page.waitVisible("[data-method-kind='pin']", 20000);
    await page.press("Escape");
    await page.waitGone("#settingsModal");
    await page.tabTo("[onclick='lockVault()']");
    await page.press("Enter");
    await page.waitVisible("#quickPinInput");
    assert.equal(await page.eval("document.activeElement.id"), "quickPinInput", "the PIN field is ready for typing");
    await page.type(PIN);
    await page.press("Enter");
    await page.waitFor("!isVaultLocked()", "unlock with the PIN", 20000);
  }],

  ["I2 keyboard only: the phone menu takes the focus and gives it back", async world => {
    const server = await world.server(), profile = await world.browser.profile();
    const page = await profile.open(server.url, { width: 390, height: 844 });
    await page.register("alice");
    await page.tabTo("#bnavMenu");
    await page.press("Enter");
    await page.waitFor(`document.getElementById("sidebarPane").contains(document.activeElement)`, "focus in the menu");
    await page.press("Escape");
    await page.waitGone("#sidebarPane");
    assert.equal(await page.eval("document.activeElement.id"), "bnavMenu");
  }],

  ["a folder in the sidebar shows its items", async world => {
    const server = await world.server(), profile = await world.browser.profile();
    const page = await profile.open(server.url);
    await page.register("alice");
    await page.eval(`(async () => { vaultItems.push(...${JSON.stringify(ITEMS)}); await saveVaultItems(); renderFoldersList(); renderVaultItems(""); })()`);
    await page.click("#sidebarFoldersList li:nth-child(2) .nav-item, #sidebarFoldersList li.nav-item:nth-child(2)");
    await page.waitFor(`document.querySelectorAll(".item-entry").length === 1`, "only the folder's item");
    assert.match(await page.text("#vaultItemsContainer"), /Mail/);
    assert.deepEqual(page.problems, []);
  }],
];

runChecks("Web vault screens in Chromium", [...KEYBOARD, ...matrix], { jobs: 5 });
