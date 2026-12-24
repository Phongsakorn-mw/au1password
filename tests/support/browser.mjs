// Real servers, a fake GitHub and real Chromium for the browser tests. Clicks and keys go through CDP input
// events, so a control that is covered, disabled or off screen cannot be used by a test either.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const SUPPORT = path.dirname(fileURLToPath(import.meta.url));
export const REPO = path.resolve(SUPPORT, "../..");
export const PASSWORD = "correct horse battery staple";
const sleep = ms => new Promise(r => setTimeout(r, ms));

export async function until(check, what, timeout = 10000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`timed out: ${what}`);
    await sleep(60);
  }
}

export function totp(secret) {
  const bits = [...secret].map(c => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = crypto.createHmac("sha1", key).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

export class GitHub {
  static async start() {
    const gh = new GitHub();
    gh.proc = spawn("python3", [path.join(SUPPORT, "fake_github.py")], { stdio: ["pipe", "pipe", "inherit"] });
    gh.url = await new Promise(resolve => readline.createInterface({ input: gh.proc.stdout }).once("line", resolve));
    return gh;
  }

  async admin(action, query = {}, body) {
    const res = await fetch(`${this.url}/__admin/${action}?${new URLSearchParams(query)}`, { method: "POST", body });
    return res;
  }

  async state() { return (await this.admin("state")).json(); }
  async pushes() { return (await this.state()).puts.length; }
  async read(repo, file = "vault.enc") {
    const res = await this.admin("read", { repo, path: file });
    return res.ok ? Buffer.from(await res.arrayBuffer()).toString() : null;
  }
  stop() { this.proc.kill(); }
}

export class Server {
  static async start(root, { github, copyOf, env = {} } = {}) {
    const srv = new Server();
    Object.assign(srv, { root, github, env });
    srv.dir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_test_"));
    if (copyOf) fs.cpSync(copyOf.dir, srv.dir, { recursive: true });
    srv.log = `${srv.dir}.log`;
    await srv.run();
    return srv;
  }

  /** Another test can take the free port before this server does. Then the server exits, and a new port is tried. */
  async run() {
    for (let tries = 1; !await this.runOnFreePort(); tries += 1) {
      if (tries === 5) throw new Error(`server did not start: ${fs.readFileSync(this.log, "utf8").slice(-2000)}`);
    }
  }

  async runOnFreePort() {
    this.port = await new Promise(resolve => {
      const probe = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = probe.address();
        probe.close(() => resolve(port));
      });
    });
    const { DATABASE_URL, ...inherited } = process.env;
    const out = fs.openSync(this.log, "a"), written = fs.fstatSync(out).size;
    this.proc = spawn("python3", [path.join(SUPPORT, "serve.py"), this.root], {
      stdio: ["ignore", out, out],
      env: {
        ...inherited, AU1_DATA_DIR: this.dir, AU1_FAKE_GITHUB: this.github?.url || "http://127.0.0.1:9", PORT: String(this.port),
        PYTHONUNBUFFERED: "1", GITHUB_CLIENT_ID: "test-client", GITHUB_CLIENT_SECRET: "test-secret",
        ALLOWED_ORIGINS: `http://localhost:${this.port},http://127.0.0.1:${this.port}`, ...this.env,
      },
    });
    this.url = `http://localhost:${this.port}`;
    const running = () => fs.readFileSync(this.log).subarray(written).includes("server running on");
    await until(() => running() || this.proc.exitCode !== null, "server start", 20000);
    return this.proc.exitCode === null;
  }

  async stop() {
    if (this.proc.exitCode !== null) return;
    const gone = new Promise(resolve => this.proc.once("exit", resolve));
    this.proc.kill();
    await gone;
  }

  /** Everything the server wrote to disk: database, journals and log. SQLite may remove a journal while this reads. */
  written() {
    const read = file => {
      try {
        return [{ file: path.relative(this.dir, file), text: fs.readFileSync(file).toString("latin1") }];
      } catch (err) {
        if (["ENOENT", "EISDIR"].includes(err.code)) return [];
        throw err;
      }
    };
    return [...fs.readdirSync(this.dir, { recursive: true }).map(f => path.join(this.dir, f)), this.log].flatMap(read);
  }

  async cleanup() {
    await this.stop();
    fs.rmSync(this.dir, { recursive: true, force: true });
    fs.rmSync(this.log, { force: true });
  }
}

class Connection {
  static async open(url) {
    const conn = new Connection();
    conn.socket = new WebSocket(url);
    conn.pending = new Map();
    conn.listeners = [];
    conn.next = 1;
    await new Promise((resolve, reject) => { conn.socket.onopen = resolve; conn.socket.onerror = reject; });
    conn.socket.onmessage = ({ data }) => {
      const msg = JSON.parse(data);
      if (!msg.id) return conn.listeners.forEach(fn => fn(msg.method, msg.params));
      const { resolve, reject, method } = conn.pending.get(msg.id);
      conn.pending.delete(msg.id);
      msg.error ? reject(new Error(`${method}: ${msg.error.message}`)) : resolve(msg.result);
    };
    return conn;
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      this.pending.set(this.next, { resolve, reject, method });
      this.socket.send(JSON.stringify({ id: this.next++, method, params }));
    });
  }
}

export class Browser {
  static withExtension(dir) {
    return Browser.launch(["--enable-unsafe-extension-debugging", `--disable-extensions-except=${dir}`, `--load-extension=${dir}`]);
  }

  static async launch(extraArgs = []) {
    const browser = new Browser();
    browser.dir = fs.mkdtempSync(path.join(os.tmpdir(), "au1_chromium_"));
    browser.proc = spawn("chromium", [
      "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--remote-debugging-port=0", "--lang=en-US",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1", `--user-data-dir=${browser.dir}`, ...extraArgs, "about:blank",
    ], { stdio: ["ignore", "ignore", "pipe"] });
    const ws = await new Promise((resolve, reject) => {
      let text = "";
      browser.proc.stderr.on("data", chunk => {
        const found = (text += chunk).match(/DevTools listening on (ws:\S+)/);
        if (found) resolve(found[1]);
      });
      browser.proc.once("exit", () => reject(new Error(`chromium exited: ${text.slice(-500)}`)));
    });
    browser.host = new URL(ws).host;
    browser.conn = await Connection.open(ws);
    return browser;
  }

  /** A person's browser profile: its pages share storage, other profiles see none of it. */
  async profile() {
    const { browserContextId } = await this.conn.send("Target.createBrowserContext");
    return { open: (url, options) => this.open(url, { ...options, browserContextId }) };
  }

  /** The address of an unpacked extension's page. Chromium derives the id from the folder. Only the first profile has it. */
  async extensionPage(dir, page) {
    const id = crypto.createHash("sha256").update(dir).digest("hex").slice(0, 32).replace(/./g, c => String.fromCharCode(97 + parseInt(c, 16)));
    await until(async () => (await this.conn.send("Target.getTargets")).targetInfos.some(t => t.url.startsWith(`chrome-extension://${id}/`)), `the extension in ${dir}`, 20000);
    return `chrome-extension://${id}/${page}`;
  }

  async open(url, { browserContextId, width = 1280, height = 800, lang = "en", theme = "slate" } = {}) {
    const { targetId } = await this.conn.send("Target.createTarget", { url: url.startsWith("chrome-extension:") ? url : "about:blank", browserContextId, newWindow: true });
    const page = new Page();
    page.conn = await Connection.open(`ws://${this.host}/devtools/page/${targetId}`);
    page.requests = [];
    page.problems = [];
    page.conn.listeners.push((method, params) => page.observe(method, params));
    for (const domain of ["Page", "Runtime", "Network", "Log"]) await page.conn.send(`${domain}.enable`);
    const inExtension = url.startsWith("chrome-extension:"); // a page cannot navigate to an extension by itself
    await page.size(width, height, inExtension ? false : undefined);
    await page.conn.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      window.open = url => { window.__opened = url; return {}; };
      if (!localStorage.getItem("au1_lang")) { localStorage.setItem("au1_lang", ${JSON.stringify(lang)}); localStorage.setItem("au1_theme", ${JSON.stringify(theme)}); }
    ` });
    await (inExtension ? page.reload() : page.goto(url));
    return page;
  }

  async close() {
    const gone = new Promise(resolve => this.proc.once("exit", resolve));
    this.proc.kill("SIGKILL");
    await gone;
    fs.rmSync(this.dir, { recursive: true, force: true, maxRetries: 5 });
  }
}

const KEYS = { Enter: [13, "\r"], Tab: [9], Escape: [27], ArrowDown: [40], ArrowUp: [38], ArrowRight: [39], ArrowLeft: [37], Space: [32, " "], Backspace: [8] };

export class Page {
  observe(method, params) {
    if (method === "Network.requestWillBeSent") {
      this.requests.push({ method: params.request.method, url: params.request.url, headers: params.request.headers, body: params.request.postData || "" });
    } else if (method === "Runtime.exceptionThrown") {
      this.problems.push(`exception: ${params.exceptionDetails.exception?.description || params.exceptionDetails.text}`);
    } else if (method === "Runtime.consoleAPICalled" && params.type === "error") {
      this.problems.push(`console.error: ${params.args.map(a => a.value ?? a.description).join(" ")}`);
    } else if (method === "Log.entryAdded" && params.entry.level === "error") {
      this.problems.push(`${params.entry.text} ${params.entry.url || ""}`);
    }
  }

  send(method, params) { return this.conn.send(method, params); }

  async eval(expression) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
    return result.value;
  }

  async goto(url) {
    const loaded = new Promise(resolve => this.conn.listeners.push(function done(method) { if (method === "Page.loadEventFired") resolve(); }));
    await this.send("Page.navigate", { url });
    await loaded;
  }

  async reload() {
    await this.eval("window.__before_reload = true");
    await this.send("Page.reload");
    await until(() => this.eval("!window.__before_reload && document.readyState === 'complete'").catch(() => false), "reload");
  }

  size(width, height, mobile = width < 600) { return this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile }); }

  waitFor(condition, what = condition, timeout) {
    return until(() => this.eval(`Boolean(${condition})`).catch(() => false), what, timeout);
  }

  visible(selector) {
    return this.eval(`Boolean(document.querySelector(${JSON.stringify(selector)})?.checkVisibility({ visibilityProperty: true, opacityProperty: true }))`);
  }

  waitVisible(selector, timeout) { return until(() => this.visible(selector), `${selector} to appear`, timeout); }
  waitGone(selector, timeout) { return until(async () => !(await this.visible(selector)), `${selector} to disappear`, timeout); }
  text(selector) { return this.eval(`document.querySelector(${JSON.stringify(selector)})?.innerText.trim() ?? null`); }
  waitText(selector, pattern, timeout) {
    return until(async () => pattern.test(await this.text(selector) || ""), `${selector} to say ${pattern}`, timeout)
      .catch(async err => { throw new Error(`${err.message}, it says ${JSON.stringify(await this.text(selector))}`); });
  }

  async click(selector) {
    await this.waitVisible(selector);
    const point = await until(() => this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el || el.disabled) return null;
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
      const r = el.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
      const hit = document.elementFromPoint(x, y);
      return hit && (el.contains(hit) || hit.contains(el) && hit.tagName === "LABEL") ? { x, y } : null;
    })()`), `${selector} to be clickable`);
    for (const type of ["mousePressed", "mouseReleased"]) await this.send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
  }

  async type(text) { await this.send("Input.insertText", { text }); }

  async press(key, modifiers = 0) {
    const [code, text] = KEYS[key];
    const event = { key: key === "Space" ? " " : key, code: key, windowsVirtualKeyCode: code, modifiers };
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", ...event, ...(text && { text }) });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...event });
  }

  /** Move focus with Tab alone until it lands on selector, the way a keyboard user has to. */
  async tabTo(selector, limit = 60) {
    for (let i = 0; i < limit; i++) {
      if (await this.eval(`document.activeElement?.matches(${JSON.stringify(selector)}) ?? false`)) return;
      await this.press("Tab");
    }
    throw new Error(`Tab never reached ${selector}`);
  }

  async fill(selector, value) {
    await this.click(selector);
    await this.eval(`document.querySelector(${JSON.stringify(selector)}).select?.()`);
    await this.press("Backspace");
    await this.type(value);
  }

  async choose(selector, value) {
    await this.waitVisible(selector);
    await this.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.value = ${JSON.stringify(value)};
      el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  }

  async screenshot(file) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, Buffer.from(data, "base64"));
  }

  async addAuthenticator({ prf = true } = {}) {
    await this.send("WebAuthn.enable", { enableUI: false });
    const { authenticatorId } = await this.send("WebAuthn.addVirtualAuthenticator", { options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: prf,
    } });
    return authenticatorId;
  }

  async register(username, password = PASSWORD) {
    await this.click("#tabAuthRegister");
    await this.fill("#authUsernameInput", username);
    await this.fill("#masterPasswordInput", password);
    await this.fill("#confirmPasswordInput", password);
    await this.press("Enter");
    await this.waitFor("!isVaultLocked()", "sign-up", 20000);
  }

  async signIn(username, password = PASSWORD) {
    await this.fill("#authUsernameInput", username);
    await this.fill("#masterPasswordInput", password);
    await this.press("Enter");
    await this.waitFor("!isVaultLocked()", "sign-in", 20000);
  }

  async addItem(title, password = "Item-pass-1!") {
    await this.eval("openNewItemModal('login')");
    await this.fill("#itemTitleInput", title);
    await this.fill("#itemPasswordInput", password);
    await this.click("#btnSaveItemModal");
    await this.waitGone("#itemModal");
  }

  /** Turn on 2FA for the signed-in account. Returns the authenticator secret. */
  async enable2fa() {
    const post = (path, body) => this.eval(`fetch("${path}", { method: "POST", headers: getAuthHeaders(), body: ${JSON.stringify(JSON.stringify(body))} }).then(async r => ({ status: r.status, ...await r.json() }))`);
    const { secret } = await post("/api/auth/2fa/setup", {});
    assert.equal((await post("/api/auth/2fa/enable", { code: totp(secret) })).status, 200, "2FA was not turned on");
    return secret;
  }

  async openSync() {
    if (!await this.visible("#syncHubModal")) await this.click("#syncStatusPill");
    await this.waitVisible("#syncHubModal");
  }

  /** The next call of owner[name] in the page waits until release(). */
  hold(owner, name) {
    return this.eval(`(() => {
      const owner = ${owner}, real = owner.${name};
      window.__holding = false;
      owner.${name} = async (...args) => {
        owner.${name} = real;
        window.__holding = true;
        await new Promise(go => { window.__release = go; });
        return real.apply(owner, args);
      };
    })()`);
  }

  release() { return this.eval("window.__release()"); }

  async openSettings() {
    await this.click("[onclick^='openSettingsModal']");
    await this.waitVisible("#settingsModal");
  }

  /** Press Connect and come back from GitHub's page after the person there approved it. Returns the page that opens then. */
  async comeBackFromGitHub(profile, github, login, look) {
    await this.openSync();
    await this.eval("window.__opened = null");
    await this.click("#btnConnectGithubOAuth");
    await this.waitFor("window.__opened", "the GitHub sign-in page");
    const authorize = new URL(await this.eval("window.__opened"));
    const code = crypto.randomUUID();
    await github.admin("oauth-code", { login, code });
    const back = `${authorize.searchParams.get("redirect_uri")}?${new URLSearchParams({ state: authorize.searchParams.get("state"), code })}`;
    return profile.open(back, look);
  }

  async connectGitHub(profile, github, login) {
    const question = await this.comeBackFromGitHub(profile, github, login);
    if (await question.visible("#go")) await question.click("#go");
    await until(() => this.eval(`fetch("/api/sync/status", { headers: getAuthHeaders() }).then(r => r.json()).then(s => s.state !== "disconnected")`), "GitHub to be connected");
  }

  titles() { return this.eval("vaultItems.filter(i => !i.trashed).map(i => i.title).sort()"); }
}

/** Run named checks, a few at a time, each with its own servers and profile. Exits non-zero when one fails. */
export async function runChecks(title, checks, { jobs = 6, browserArgs } = {}) {
  const only = process.argv.includes("--only") ? process.argv[process.argv.indexOf("--only") + 1] : "";
  const queue = checks.filter(([name]) => name.includes(only)).map(([name, fn]) => ({ name, fn }));
  console.log(`\n=== ${title} (${root()}) ===`);
  const browser = await Browser.launch(browserArgs);
  const pending = [...queue];
  await Promise.all(Array.from({ length: jobs }, async () => {
    for (let check = pending.shift(); check; check = pending.shift()) {
      const cleanups = [];
      const world = {
        browser,
        github: async () => { const gh = await GitHub.start(); cleanups.push(() => gh.stop()); return gh; },
        after: cleanup => cleanups.push(cleanup),
        server: async options => { const srv = await Server.start(root(), options); cleanups.push(() => srv.cleanup()); return srv; },
      };
      try {
        await check.fn(world);
      } catch (err) {
        check.error = err;
      }
      for (const cleanup of cleanups.reverse()) await cleanup();
      console.log(check.error ? `  FAIL  ${check.name}\n        ${String(check.error.message).split("\n").slice(0, 60).join("\n        ")}` : `  PASS  ${check.name}`);
    }
  }));
  await browser.close();
  const failed = queue.filter(c => c.error).length;
  console.log(`\n${title}: ${queue.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

export function root() {
  const at = process.argv.indexOf("--root");
  return at > 0 ? path.resolve(process.argv[at + 1]) : REPO;
}

export { assert };
