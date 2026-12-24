// The Sync Center on screen: does it say what is true, and does it keep everybody's edits?
// usage: node tests/test_sync_browser.mjs [--root <checkout>] [--only <text>]
import { assert, runChecks, until } from "./support/browser.mjs";

const PILL = "#syncStatusPill";
const PUSH = "#syncHubModal #btnSyncPush, #syncHubModal [onclick='triggerPushSync()']";
const PULL = "#syncHubModal #btnSyncPull, #syncHubModal [onclick='triggerPullSync()']";

const status = page => page.eval(`fetch("/api/sync/status", { headers: getAuthHeaders() }).then(r => r.ok ? r.json() : fetch("/api/sync/providers", { headers: getAuthHeaders() }).then(r => r.json()))`);

async function connected(world, { mode = "manual", policy = "prompt", user = "alice", items = [] } = {}) {
  const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
  const page = await profile.open(server.url);
  await page.register(user);
  for (const title of items) await page.addItem(title);
  await page.connectGitHub(profile, github, user);
  await until(async () => (await status(page)).providers?.github?.repo, "the server to store the connection");
  await page.eval(`fetch("/api/sync/config", { method: "POST", headers: getAuthHeaders(), body: '${JSON.stringify({ sync_mode: mode, conflict_policy: policy })}' })`);
  await closeSync(page);
  await page.openSync();
  return { github, server, profile, page };
}

async function closeSync(page) {
  await page.click("#syncHubModal .modal-header button");
  await page.waitGone("#syncHubModal");
}

/** Machine B starts from a copy of machine A. Then both change the vault, and A pushes first. */
async function diverged(world, policy) {
  const a = await connected(world, { policy, items: ["Shared"] });
  await a.page.click(PUSH);
  await a.page.waitText(PILL, /synced/i);
  await a.server.stop();
  const second = await world.server({ github: a.github, copyOf: a.server });
  await a.server.run();
  const profileA = await world.browser.profile(), profileB = await world.browser.profile();
  const pageA = await profileA.open(a.server.url), pageB = await profileB.open(second.url);
  await pageA.signIn("alice");
  await pageB.signIn("alice");
  await pageA.addItem("From machine A");
  await pageA.openSync();
  await pageA.click(PUSH);
  await until(async () => JSON.parse(await a.github.read("alice/au1password-vault") || "{}").ciphertext_base64
    === await pageA.eval("activeVaultEnvelope.ciphertext_base64"), "machine A to push");
  await pageB.addItem("From machine B");
  await pageB.openSync();
  return { github: a.github, pageA, pageB };
}

/** The page's next call of this crypto function waits until release(page). */
const hold = (page, name) => page.eval(`(() => {
  const real = Au1Crypto.${name};
  window.__holding = false;
  Au1Crypto.${name} = async (...args) => {
    Au1Crypto.${name} = real;
    window.__holding = true;
    await new Promise(go => { window.__release = go; });
    return real(...args);
  };
})()`);
const release = page => page.eval("window.__release()");

async function signOut(page) {
  await page.click("#btnLogoutUser");
  await page.waitVisible("#unlockModal");
}

/** bob has an account with one item. Returns what the server holds for him, read in his own browser. */
async function bobElsewhere(world, server) {
  const own = await (await world.browser.profile()).open(server.url);
  await own.register("bob");
  await own.addItem("Bob's item");
  return async () => {
    await own.reload();
    await own.waitFor("!isVaultLocked()");
    return own.titles();
  };
}

const CHECKS = [
  ["S1 signing out leaves nothing of the account in the page for the next person", async world => {
    const { page } = await connected(world, { items: ["Alice's item"] });
    await page.click(PUSH);
    await page.waitText(PILL, /synced/i);
    await page.click("#syncVersions summary");
    await page.eval(`document.getElementById("syncRepoInput").value = "alice-private-repo"`);
    const traces = () => page.eval(`(() => {
      const typed = [...document.querySelectorAll("input, textarea")].map(field => field.value);
      return [document.body.outerHTML, ...typed].join("\\n").match(/.{0,60}(alice|Item-pass-1|authorize\\?).{0,40}/gi) || [];
    })()`);
    assert.ok((await traces()).length > 3, "the check itself finds nothing");
    await closeSync(page);
    await signOut(page);
    assert.deepEqual(await traces(), [], "still in the page after signing out");
    assert.equal(await page.eval(`document.querySelector("${PILL}").dataset.state`), "disconnected");
    await page.register("bob");
    await page.openSync();
    await page.waitText(PILL, /not connected/i);
    assert.equal(await page.eval(`document.getElementById("syncVersions").open`), false);
    assert.deepEqual(await traces(), [], "shown to the next person");
  }],

  ["S1 connecting tells the browser's other tabs no names", async world => {
    const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
    const alice = await profile.open(server.url), bob = await profile.open(server.url);
    await alice.register("alice");
    await bob.register("bob");
    await bob.eval(`window.__heard = []; new BroadcastChannel("au1_sync").onmessage = e => window.__heard.push(e.data)`);
    await alice.connectGitHub(profile, github, "alice");
    await alice.waitText(PILL, /synced/i);
    const heard = await until(() => bob.eval("window.__heard.length && JSON.stringify(window.__heard)"), "the message to other tabs");
    assert.doesNotMatch(heard, /alice/, "another account's tab was told who connected");
    await bob.waitText(PILL, /not connected/i);
  }],

  ["S1 opening another file stops when that person signs out", async world => {
    const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
    const carol = await (await world.browser.profile()).open(server.url);
    await carol.register("carol", "another long password");
    await carol.addItem("Carol's item");
    await github.admin("write", { repo: "alice/au1password-vault" }, await carol.eval("JSON.stringify(activeVaultEnvelope)"));
    const bobsTitles = await bobElsewhere(world, server);
    const page = await profile.open(server.url);
    await page.register("alice");
    await page.connectGitHub(profile, github, "alice");
    await page.fill("#syncOtherPassword", "another long password");
    await hold(page, "decryptVaultEnvelope");
    await page.click("#btnSyncOtherOpen");
    await page.waitFor("window.__holding", "the file to be opened");
    await closeSync(page);
    await signOut(page);
    await page.signIn("bob");
    await release(page);
    await new Promise(r => setTimeout(r, 2500));
    assert.deepEqual(await page.titles(), ["Bob's item"], "the file was brought into the next person's page");
    assert.deepEqual(await bobsTitles(), ["Bob's item"], "the file was saved into the next person's vault");
  }],

  ["S1 a save that is under way stops when the vault locks and someone else signs in", async world => {
    const server = await world.server(), bobsTitles = await bobElsewhere(world, server);
    const page = await (await world.browser.profile()).open(server.url);
    await page.register("alice");
    await page.addItem("Alice's item");
    await page.eval("openNewItemModal('login')");
    await page.fill("#itemTitleInput", "Alice's second item");
    await page.fill("#itemPasswordInput", "Item-pass-1!");
    await hold(page, "encryptVaultEnvelope");
    await page.click("#btnSaveItemModal");
    await page.waitFor("window.__holding", "the save to start");
    await page.eval("lockVault()");
    await page.signIn("bob");
    await release(page);
    await new Promise(r => setTimeout(r, 1500));
    assert.deepEqual(await page.titles(), ["Bob's item"], "the items of one person are on the next person's screen");
    assert.deepEqual(await bobsTitles(), ["Bob's item"], "the next person's vault was replaced");
  }],

  ["S6 connecting names the repository and shows it as synced", async world => {
    const github = await world.github(), server = await world.server({ github }), profile = await world.browser.profile();
    const page = await profile.open(server.url);
    await page.register("alice");
    await page.waitText(PILL, /not connected/i);
    await page.connectGitHub(profile, github, "alice");
    await page.waitText(PILL, /synced/i);
    await page.waitText("#syncHubModal", /alice\/au1password-vault/);
    assert.ok(await github.read("alice/au1password-vault"), "connected, but the vault never reached GitHub");
    assert.doesNotMatch(await page.text("#syncHubModal"), /not connected/i);
  }],

  ["S6 a failed push is shown, and clears once a push works", async world => {
    const { github, page } = await connected(world);
    await closeSync(page);
    await page.addItem("Unsent");
    await page.waitText(PILL, /not sent|pending|waiting/i);
    await github.admin("fail-puts", { status: 500, count: 2 });
    await page.openSync();
    await page.click(PUSH);
    await page.waitText(PILL, /failed|error/i);
    await page.waitText("#syncHubModal", /GitHub/);
    await github.admin("fail-puts", { status: 500, count: 0 });
    await page.click(PUSH);
    await page.waitText(PILL, /synced/i);
    assert.doesNotMatch(await page.text("#syncHubModal"), /failed/i);
  }],

  ["S6 a revoked GitHub sign-in asks to connect again", async world => {
    const { github, page } = await connected(world);
    await closeSync(page);
    await page.addItem("Unsent");
    await github.admin("revoke-token", { login: "alice" });
    await page.openSync();
    await page.click(PUSH);
    await page.waitText(PILL, /failed|error/i);
    await page.waitText("#syncHubModal", /connect again|reconnect/i);
    await page.waitVisible("#btnConnectGithubOAuth");
  }],

  ["S6 disconnecting shows as disconnected and stays that way after a reload", async world => {
    const { github, page } = await connected(world, { mode: "auto" });
    await page.click("#btnSyncDisconnect");
    await page.waitText(PILL, /not connected/i);
    await page.reload();
    await page.waitFor("!isVaultLocked()");
    await page.waitText(PILL, /not connected/i);
    const pushes = await github.pushes();
    await page.addItem("After disconnecting");
    await new Promise(r => setTimeout(r, 2500));
    assert.equal(await github.pushes(), pushes, "a disconnected account still pushed");
  }],

  ["S6 mode and conflict policy survive a reload", async world => {
    const { page } = await connected(world);
    await page.choose("#syncModeSelect", "periodic");
    await page.choose("#syncConflictSelect", "local");
    await new Promise(r => setTimeout(r, 500));
    await page.reload();
    await page.waitFor("!isVaultLocked()");
    await page.openSync();
    await page.waitFor(`document.getElementById("syncModeSelect").value === "periodic"`);
    assert.equal(await page.eval(`document.getElementById("syncConflictSelect").value`), "local");
  }],

  ["S2 auto: a save in the page reaches GitHub and the pill follows", async world => {
    const { github, page } = await connected(world, { mode: "auto" });
    await closeSync(page);
    const before = await github.read("alice/au1password-vault");
    await page.addItem("Sent by itself");
    await until(async () => await github.read("alice/au1password-vault") !== before, "the automatic push");
    await page.waitText(PILL, /synced/i);
  }],

  ["S3 prompt: both versions are described, and merging keeps both edits", async world => {
    const { pageA, pageB } = await diverged(world, "prompt");
    await pageB.click(PUSH);
    await pageB.waitVisible("#syncConflictPanel");
    await pageB.waitText(PILL, /choose|conflict/i);
    assert.deepEqual(await pageB.titles(), ["From machine B", "Shared"], "something changed before the answer");
    await pageB.click("#btnConflictMerge");
    await pageB.waitText(PILL, /synced/i);
    assert.deepEqual(await pageB.titles(), ["From machine A", "From machine B", "Shared"]);
    await pageA.click(PULL);
    await until(async () => (await pageA.titles()).length === 3, "machine A to receive the merge");
  }],

  ["S3 cloud wins: the replaced edit is reported and can be brought back", async world => {
    const { pageB } = await diverged(world, "cloud");
    await pageB.click(PULL);
    await until(async () => (await pageB.titles()).includes("From machine A"), "the cloud version");
    assert.deepEqual(await pageB.titles(), ["From machine A", "Shared"]);
    await pageB.waitVisible("#syncNotice");
    await pageB.click("#btnNoticeVersions");
    await pageB.click("#syncVersionsList [data-version-action='merge']");
    await until(async () => (await pageB.titles()).length === 3, "the replaced edit to come back");
  }],

  ["S3 this device wins: the cloud follows, and the replaced version is reported", async world => {
    const { pageA, pageB } = await diverged(world, "local");
    await pageB.click(PUSH);
    await pageB.waitText(PILL, /synced/i);
    await pageB.waitVisible("#syncNotice");
    await pageA.click(PULL);
    await until(async () => (await pageA.titles()).includes("From machine B"), "machine A to receive the winner");
  }],

  ["S3 two tabs changing one item at the same time keep both versions", async world => {
    const server = await world.server(), profile = await world.browser.profile(), other = await world.browser.profile();
    const one = await profile.open(server.url);
    await one.register("alice");
    await one.addItem("Bank", "original");
    const two = await other.open(server.url);
    await two.signIn("alice");
    for (const [page, password] of [[one, "from tab one"], [two, "from tab two"]]) {
      await page.eval("editItem(vaultItems[0].id)");
      await page.fill("#itemPasswordInput", password);
      await page.click("#btnSaveItemModal");
      await page.waitGone("#itemModal");
    }
    const passwords = await two.eval("vaultItems.map(i => i.password).sort()");
    assert.deepEqual(passwords, ["from tab one", "from tab two"], "one of the two edits is gone");
  }],

  ["S5 a damaged cloud file is refused on screen and the vault stays", async world => {
    const { github, page } = await connected(world, { items: ["Keep me"] });
    await github.admin("write", { repo: "alice/au1password-vault" }, "not a vault");
    await page.click(PULL);
    await page.waitText("#syncHubModal", /damaged|not an Au1Password vault/i);
    assert.deepEqual(await page.titles(), ["Keep me"]);
    await page.reload();
    await page.waitFor("!isVaultLocked()");
    assert.deepEqual(await page.titles(), ["Keep me"]);
  }],

  ["S5 a cloud file that does not open is refused, and the page keeps saying so", async world => {
    const { github, page } = await connected(world, { items: ["Keep me"] });
    await page.click(PUSH);
    await page.waitText(PILL, /synced/i);
    const file = JSON.parse(await github.read("alice/au1password-vault"));
    file.cipher.tag_base64 = Buffer.alloc(16).toString("base64");
    await github.admin("write", { repo: "alice/au1password-vault" }, JSON.stringify(file));
    await page.click(PULL);
    await page.waitText("#syncMessage", /cannot be opened/i);
    await page.waitText(PILL, /failed/i);
    await page.reload();
    await page.waitFor("!isVaultLocked()");
    await page.waitText(PILL, /failed/i);
    assert.deepEqual(await page.titles(), ["Keep me"]);
  }],

  ["S5 a cloud file that opens but holds no vault is refused", async world => {
    const { github, page } = await connected(world, { policy: "cloud", items: ["Keep me"] });
    await page.click(PUSH);
    await page.waitText(PILL, /synced/i);
    const blob = () => page.eval(`fetch("/api/vault/blob", { headers: getAuthHeaders() }).then(r => r.text())`);
    const before = await blob();
    for (const vault of [{ version: 1, items: "damaged" }, { version: 1, items: { a: {} } }, { version: 1, items: ["a"] }, { version: 1 }]) {
      const file = await page.eval(`Au1Crypto.encryptVaultEnvelope(${JSON.stringify(vault)}, activeVaultKey, activeVaultEnvelope.kdf).then(JSON.stringify)`);
      await github.admin("write", { repo: "alice/au1password-vault" }, file);
      await page.click(PULL);
      await page.waitText("#syncMessage", /cannot be opened/i);
      await page.waitText(PILL, /failed/i);
      assert.equal(await blob(), before, `${JSON.stringify(vault)} replaced the stored vault`);
      assert.deepEqual(await page.titles(), ["Keep me"]);
    }
  }],

  ["S5 a damaged cloud file can be replaced, and is not put back into the vault later", async world => {
    const { github, page } = await connected(world, { items: ["Keep me"] });
    await page.click(PUSH);
    await page.waitText(PILL, /synced/i);
    const file = JSON.parse(await github.read("alice/au1password-vault"));
    file.cipher.tag_base64 = Buffer.alloc(16).toString("base64");
    await github.admin("write", { repo: "alice/au1password-vault" }, JSON.stringify(file));
    assert.equal(await page.visible("#btnSyncReplace"), false);
    await page.click(PULL);
    await page.click("#btnSyncReplace");
    await page.waitText(PILL, /synced/i);
    assert.deepEqual(JSON.parse(await github.read("alice/au1password-vault")), await page.eval("activeVaultEnvelope"));
    await page.click("#btnNoticeVersions");
    for (const action of ["restore", "merge"]) {
      await page.click(`#syncVersionsList [data-version-action='${action}']`);
      await page.waitText("#syncMessage", /damaged/i);
    }
    await page.reload();
    await page.waitFor("!isVaultLocked()");
    assert.deepEqual(await page.titles(), ["Keep me"]);
  }],

  ["S5 a vault file from another account can only be opened with its own password", async world => {
    const github = await world.github(), server = await world.server({ github });
    const bobProfile = await world.browser.profile(), aliceProfile = await world.browser.profile();
    const bob = await bobProfile.open(server.url);
    await bob.register("bob", "another long password");
    await bob.addItem("Bob's item");
    const foreign = await bob.eval("JSON.stringify(activeVaultEnvelope)");
    await github.admin("write", { repo: "alice/au1password-vault" }, foreign);
    const alice = await aliceProfile.open(server.url);
    await alice.register("alice");
    await alice.addItem("Alice's item");
    await alice.connectGitHub(aliceProfile, github, "alice");
    await alice.waitText(PILL, /synced/i);
    assert.equal(await github.read("alice/au1password-vault"), foreign, "the other vault file was overwritten");
    await alice.waitVisible("#syncOtherFile");
    await alice.fill("#syncOtherPassword", "wrong password here");
    await alice.click("#btnSyncOtherOpen");
    await alice.waitText("#syncOtherFile", /could not be opened|does not open/i, 20000);
    assert.deepEqual(await alice.titles(), ["Alice's item"]);
    await alice.fill("#syncOtherPassword", "another long password");
    await alice.click("#btnSyncOtherOpen");
    await until(async () => (await alice.titles()).length === 2, "the other file's items", 20000);
  }],
];

await runChecks("Sync Center in Chromium", CHECKS);
