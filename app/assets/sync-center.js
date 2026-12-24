// A version from the cloud is always opened with this vault's key here before the server may store it.
const SyncCenter = (() => {
  "use strict";

  const FAST_POLL = 1000, SLOW_POLL = 60000, FAST_POLLS = 25;
  const RECONNECT = new Set(["auth_failed", "repo_missing"]);
  const DAMAGED = new Set(["remote_invalid", "remote_unreadable"]);
  const NOTHING_TAKEN = new Set(["sync_toast_same", "sync_toast_kept", "sync_toast_kept_policy"]);
  const el = id => document.getElementById(id);

  let status = null, busy = false, queue = Promise.resolve(), timer = null, fastPolls = 0, answeredConflict = null, waitingForGitHub = false;

  class SyncProblem extends Error {
    constructor(code, message, data = {}) {
      super(message);
      Object.assign(this, { code, data });
    }
  }

  async function api(method, path, body) {
    const same = sessionGuard();
    let res;
    try {
      res = await fetch(path, { method, headers: getAuthHeaders(), body: body && JSON.stringify(body) });
    } catch (_) {
      throw new SyncProblem("offline", t("sync_err_offline"));
    }
    const data = same(await res.json().catch(() => ({})));
    if (res.status === 401) handleSessionUnauthorized();
    same();
    if (!res.ok) throw new SyncProblem(data.code, data.error || `HTTP ${res.status}`, data);
    return data;
  }

  const explain = problem => (I18N.en[`sync_err_${problem.code}`] ? t(`sync_err_${problem.code}`) : problem.message);

  /** Null when the envelope does not open. */
  async function openEnvelope(envelope, secret = activeVaultKey) {
    const same = sessionGuard();
    const opened = same(await Au1Crypto.decryptVaultEnvelope(envelope, secret).catch(() => null));
    return opened && opened.vault;
  }

  /** Run after the saves already queued, and before the next one. */
  function inSaveOrder(work) {
    const same = sessionGuard(), next = () => work(same());
    const result = vaultSaveChain.then(next, next);
    vaultSaveChain = result.catch(() => false);
    return result;
  }

  async function send(resolution) {
    await inSaveOrder(() => {});
    try {
      const done = await api("POST", "/api/sync/push", { resolution });
      showToast(t(done.overwrote_cloud ? "sync_toast_overwrote" : "sync_toast_pushed"));
    } catch (problem) {
      const cloudWins = problem.code === "sync_conflict" && status?.conflict_policy === "cloud";
      if (problem.code !== "remote_newer" && !cloudWins) throw problem;
      await receive();
    }
  }

  async function receive(resolution, { quiet = false } = {}) {
    for (let tries = 1; ; tries += 1) {
      try {
        const message = await inSaveOrder(() => receiveOnce(resolution));
        if (!quiet || !NOTHING_TAKEN.has(message)) showToast(t(message));
        return;
      } catch (problem) {
        if (!["vault_changed", "stale_pull"].includes(problem.code) || tries === 3) throw problem;
      }
    }
  }

  async function receiveOnce(resolution) {
    const same = sessionGuard();
    const pulled = await api("POST", "/api/sync/pull", { protocol: 2, resolution });
    if (pulled.status === "up_to_date") return "sync_toast_same";
    if (pulled.status !== "ready") return pulled.reason === "local_wins" ? "sync_toast_kept_policy" : "sync_toast_kept";
    if (pulled.expected_etag !== activeVaultEtag) await loadServerVersion();

    const saved = await openEnvelope(activeVaultEnvelope);
    let envelope = pulled.envelope, vault = await openEnvelope(envelope);
    if (!VaultMerge.isVault(vault)) {
      await api("POST", "/api/sync/unreadable", { revision: pulled.revision });
      throw new SyncProblem("stale_pull", t("sync_err_stale_pull"));
    }
    if (pulled.mode === "merge") {
      const base = pulled.base && await openEnvelope(pulled.base);
      const merged = VaultMerge.mergeVaults({ base, mine: buildVaultSnapshot(), theirs: vault, copyOf: conflictCopy });
      vault = { ...merged.vault, updated_at: Math.floor(Date.now() / 1000) };
      envelope = same(await Au1Crypto.encryptVaultEnvelope(vault, activeVaultKey, activeVaultEnvelope.kdf));
      announceCopies(merged.copies);
    }
    const stored = await api("POST", "/api/sync/commit", { envelope, revision: pulled.revision, expected_etag: pulled.expected_etag });
    adoptVault({ vault, envelope, etag: stored.etag, saved });
    return stored.replaced_unpushed ? "sync_toast_replaced" : pulled.mode === "merge" ? "sync_toast_merged" : "sync_toast_pulled";
  }

  async function loadServerVersion() {
    const saved = await openEnvelope(activeVaultEnvelope);
    const same = sessionGuard();
    const { envelope, etag } = await api("GET", "/api/vault/blob");
    const vault = await openEnvelope(envelope);
    if (!vault) lockDueToKeyRotation();
    same();
    adoptVault({ vault, envelope, etag, saved });
  }

  async function bringIn(vault) {
    const before = buildVaultSnapshot();
    const merged = VaultMerge.mergeVaults({ base: null, mine: before, theirs: vault, copyOf: conflictCopy });
    const added = merged.vault.items.length - before.items.length;
    showVault(merged.vault);
    if (!await saveEdit(before)) throw new SyncProblem("save_failed", lastVaultSaveError);
    showToast(t("sync_toast_brought_in", { count: added }));
    return added;
  }

  /** One action after the other. The screen is refreshed from the server afterwards, whatever happened. */
  function run(work) {
    if (!activeSessionToken) return showToast(t("need_unlock_first"));
    const token = activeSessionToken;
    queue = queue.then(() => token === activeSessionToken && perform(work, token));
    return queue;
  }

  async function perform(work, token) {
    const focused = document.activeElement;
    busy = true;
    say("");
    say("", "syncOtherError");
    render();
    let problem = null;
    try {
      await work();
    } catch (err) {
      problem = err;
    }
    if (token !== activeSessionToken) return;
    busy = false;
    await refresh();
    if (document.activeElement === document.body) focused.focus();
    if (problem && problem.code !== "sync_conflict") {
      if (!(problem instanceof SyncProblem)) console.warn("Sync:", problem);
      say(explain(problem), problem.code === "other_password" ? "syncOtherError" : "syncMessage");
      if (!isOpen()) showToast(explain(problem));
    }
  }

  const push = () => run(() => send());
  const pull = () => run(() => receive());

  const answerConflict = choice => run(async () => {
    if (choice === "local") return send("local");
    await receive(choice);
    if (choice === "merge") await send();
  });

  function connect() {
    return run(async () => {
      try {
        const answer = await api("POST", "/api/sync/github/auth-url", { lang: currentLang });
        waitingForGitHub = true;
        el("syncOpenGitHubLink").href = answer.auth_url;
        openSignInPage(answer);
      } catch (problem) {
        if (!problem.data?.needs_oauth_app) throw problem;
        el("syncTokenForm").hidden = false;
        el("syncTokenInput").focus();
      }
    });
  }

  function connectWithToken(event) {
    event.preventDefault();
    return run(async () => {
      const token = el("syncTokenInput").value.trim();
      if (!token) throw new SyncProblem("token_missing", t("sync_err_token_missing"));
      await api("POST", "/api/sync/github/create-repo", { token, repo_name: el("syncRepoInput").value.trim() });
      el("syncTokenInput").value = "";
      el("syncTokenForm").hidden = true;
      showToast(t("sync_toast_connected"));
    });
  }

  const disconnect = () => run(async () => {
    const { paused_teams: count } = await api("POST", "/api/sync/disconnect", {});
    showToast(t(count ? "sync_toast_disconnected_teams" : "sync_toast_disconnected", { count }));
  });

  const saveOption = (name, value) => run(async () => {
    await api("POST", "/api/sync/config", { [name]: value });
    showToast(t("settings_saved"));
  });

  const dismissNotice = () => run(() => api("POST", "/api/sync/notice/dismiss", {}));

  const openOtherFile = event => {
    event.preventDefault();
    return run(async () => {
      const password = el("syncOtherPassword").value;
      el("syncOtherPassword").value = "";
      const { envelope } = await api("GET", "/api/sync/other-file");
      const vault = await openEnvelope(envelope, password);
      if (!VaultMerge.isVault(vault)) throw new SyncProblem("other_password", t("sync_err_other_password"));
      const added = await bringIn(vault);
      el("syncOtherText").textContent = t("sync_other_done", { count: added });
      el("syncOtherForm").hidden = true;
    });
  };

  const useVersion = (action, id) => run(async () => {
    const { envelope } = await api("GET", `/api/sync/snapshots/${encodeURIComponent(id)}`);
    const vault = await openEnvelope(envelope);
    if (!VaultMerge.isVault(vault)) throw new SyncProblem("version_unreadable", t("sync_err_version_unreadable"));
    if (action === "merge") return bringIn(vault);
    await inSaveOrder(async () => {
      await api("POST", "/api/sync/snapshots/restore", { id, expected_etag: activeVaultEtag });
      await loadServerVersion();
    });
    showToast(t("sync_toast_restored"));
  });

  async function refresh() {
    if (!activeSessionToken) return;
    try {
      const wasConnected = status && status.state !== "disconnected";
      status = await api("GET", "/api/sync/status");
      if (waitingForGitHub && !wasConnected && status.state !== "disconnected") {
        waitingForGitHub = false;
        showToast(t("sync_toast_connected"));
      }
    } catch (problem) {
      if (problem instanceof SessionEnded) return;
      status = status && { ...status, state: "unknown" };
    }
    render();
    if (el("syncVersions").open) await showVersions();
    schedule();
    if (status?.state === "conflict" && status.conflict_policy === "cloud" && status.conflict.at !== answeredConflict) {
      answeredConflict = status.conflict.at;
      pull();
    }
  }

  function schedule() {
    clearTimeout(timer);
    if (document.hidden) return;
    const moving = waitingForGitHub || status?.state === "syncing" || (status?.state === "pending" && status.sync_mode === "auto");
    fastPolls = moving ? fastPolls + 1 : 0;
    timer = setTimeout(refresh, moving && (waitingForGitHub || fastPolls < FAST_POLLS) ? FAST_POLL : SLOW_POLL);
  }

  /** After unlocking: show the state, and take a newer version from the cloud unless syncing is manual. */
  async function start() {
    status = null;
    answeredConflict = null;
    render();
    await refresh();
    if (!status || status.state === "disconnected" || status.sync_mode === "manual" || busy) return;
    await receive(undefined, { quiet: true }).catch(() => {});
    if (activeSessionToken) await refresh();
  }

  function stop() {
    clearTimeout(timer);
    status = null;
    waitingForGitHub = false;
    busy = false;
    queue = Promise.resolve();
    el("syncTokenForm").hidden = true;
    el("syncOtherForm").hidden = false;
    el("syncOtherText").textContent = t("sync_other_body");
    el("syncOpenGitHubLink").removeAttribute("href");
    el("syncVersions").open = false;
    for (const id of ["syncModeSelect", "syncConflictSelect"]) el(id).selectedIndex = 0;
    for (const id of ["syncVersionsList", "syncConflictDevice", "syncConflictCloud", "syncNoticeText"]) el(id).replaceChildren();
    say("");
    say("", "syncOtherError");
    render();
  }

  function vaultSaved() {
    fastPolls = 0;
    if (!busy) refresh();
  }

  const isOpen = () => el("syncHubModal").classList.contains("active");

  function say(text, place = "syncMessage") {
    el(place).textContent = text;
    el(place).hidden = !text;
  }

  const when = seconds => new Date(seconds * 1000).toLocaleString(currentLang === "th" ? "th-TH" : "en-GB", { dateStyle: "medium", timeStyle: "short" });

  function describe(state) {
    const failure = status?.last_error;
    if (state === "error") return `${explain(failure)} ${t("sync_detail_error_at", { time: when(failure.at) })}`;
    if (state === "pending") return t(`sync_detail_pending_${status.sync_mode}`, { minutes: status.interval_minutes });
    if (state === "synced" && status.last_push_at) return t("sync_detail_synced_at", { time: when(Math.max(status.last_push_at, status.last_pull_at || 0)) });
    return t(`sync_detail_${state}`);
  }

  function describeSide(side) {
    const parts = [];
    if (side?.item_count != null) parts.push(t("sync_items_count", { count: side.item_count }));
    if (side?.last_modified != null) parts.push(t("sync_edited_at", { time: when(side.last_modified) }));
    return parts.join(" · ");
  }

  function render() {
    const state = busy ? "syncing" : status?.state || (activeSessionToken ? "unknown" : "disconnected");
    const linked = Boolean(status) && status.state !== "disconnected";
    const target = status?.providers?.[status.active_provider] || {};
    const needsSignIn = !linked || RECONNECT.has(status.last_error?.code);

    for (const part of [el("syncStatusPill"), el("syncStatusCard")]) part.dataset.state = state;
    el("syncStatusText").textContent = t(`sync_state_${state}`);
    el("syncHeadline").textContent = t(`sync_state_${state}`);
    el("syncDetail").textContent = describe(state);

    el("syncHubLocalCount").textContent = t("sync_local_count", { count: vaultItems.length });
    el("syncActions").hidden = needsSignIn;
    el("btnSyncReplace").hidden = !DAMAGED.has(status?.last_error?.code);
    el("btnSyncPush").className = state === "behind" ? "btn-secondary" : "btn-primary";
    el("btnSyncPull").className = state === "behind" ? "btn-primary" : "btn-secondary";
    for (const button of document.querySelectorAll("#syncHubModal .modal-body button")) button.disabled = busy;

    const conflict = !busy && status?.conflict;
    el("syncConflictPanel").hidden = !conflict;
    if (conflict) {
      el("syncConflictDevice").textContent = describeSide(conflict.device);
      el("syncConflictCloud").textContent = describeSide(conflict.cloud);
    }

    const notice = status?.notice;
    el("syncNotice").hidden = !notice;
    if (notice) el("syncNoticeText").textContent = t(`sync_notice_${notice.kind}`, { time: when(notice.at) });

    el("syncConnected").hidden = !linked;
    const link = el("syncRepoLink"), name = target.repo || target.project_id || target.endpoint_url || target.name || "";
    link.textContent = name;
    if (safeHttpUrl(target.html_url)) link.href = safeHttpUrl(target.html_url);
    else link.removeAttribute("href");
    el("syncAccount").textContent = target.login ? t("sync_signed_in_as", { login: target.login }) : target.name || "";

    el("syncConnect").hidden = !needsSignIn;
    el("btnConnectGithubOAuth").querySelector("span").textContent = t(linked ? "sync_connect_again" : "sync_gh_oauth_btn");
    el("syncWaiting").hidden = !waitingForGitHub;

    for (const [id, value] of [["syncModeSelect", status?.sync_mode], ["syncConflictSelect", status?.conflict_policy]]) {
      if (value && document.activeElement !== el(id)) el(id).value = value;
    }
    el("syncOptions").hidden = !linked;
    el("syncModeHelp").textContent = t(`sync_mode_${el("syncModeSelect").value}_help`, { minutes: status?.interval_minutes || 15 });
    el("syncPolicyHelp").textContent = t(`sync_conflict_${el("syncConflictSelect").value}_help`);
    el("syncOtherFile").hidden = !status?.other_file;
  }

  async function showVersions() {
    const { snapshots } = await api("GET", "/api/sync/snapshots").catch(() => ({ snapshots: [] }));
    const list = el("syncVersionsList");
    list.replaceChildren(...snapshots.map(version => {
      const row = document.createElement("li"), text = document.createElement("div"), buttons = document.createElement("div");
      row.className = "row";
      text.className = "row-text";
      buttons.className = "row-actions";
      text.append(line("strong", when(version.created_at)), line("span", [
        t(`sync_version_${version.source}`), version.item_count == null ? "" : t("sync_items_count", { count: version.item_count }),
      ].filter(Boolean).join(" · ")));
      for (const action of ["merge", "restore"]) {
        const button = line("button", t(`sync_version_${action}`));
        Object.assign(button, { type: "button", className: "btn-secondary btn-sm" });
        Object.assign(button.dataset, { versionAction: action, versionId: version.id });
        buttons.append(button);
      }
      row.append(text, buttons);
      return row;
    }));
    if (!snapshots.length) list.append(line("li", t("sync_versions_empty")));
  }

  function line(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }

  function open() {
    openModal("syncHubModal");
    refresh();
  }

  document.addEventListener("DOMContentLoaded", () => {
    el("syncModeSelect").addEventListener("change", e => saveOption("sync_mode", e.target.value));
    el("syncConflictSelect").addEventListener("change", e => saveOption("conflict_policy", e.target.value));
    el("syncTokenForm").addEventListener("submit", connectWithToken);
    el("syncOtherForm").addEventListener("submit", openOtherFile);
    el("syncVersions").addEventListener("toggle", () => el("syncVersions").open && showVersions());
    el("syncVersionsList").addEventListener("click", e => {
      const { versionAction, versionId } = e.target.closest("button")?.dataset || {};
      if (versionAction) useVersion(versionAction, versionId);
    });
    el("btnNoticeVersions").addEventListener("click", () => {
      el("syncVersions").open = true;
      el("syncVersions").scrollIntoView({ block: "nearest" });
    });
    render();
  });
  document.addEventListener("visibilitychange", () => (document.hidden ? clearTimeout(timer) : refresh()));
  new BroadcastChannel("au1_sync").addEventListener("message", refresh);

  return { open, start, stop, push, pull, connect, disconnect, answerConflict, dismissNotice, vaultSaved, render };
})();
