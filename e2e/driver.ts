// Starts the real app and a WebDriver server with a throwaway profile, and a
// small W3C WebDriver client to operate it.
//
// On Linux, tauri-driver launches the app. On Windows, WebView2 ignores the
// Edge driver's launch settings in elevated processes, which is how GitHub's
// runners work, so the app is started first and the driver attached to it.

import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const WINDOWS = process.platform === "win32";
const APP_ID = "io.github.harleyjm07.deadbolt";
const APP = resolve(import.meta.dirname, "../target/debug", WINDOWS ? "deadbolt.exe" : "deadbolt");
const CLOSE_WINDOW = resolve(import.meta.dirname, "close-window.py");
const PORT = 4544;
/** Its password is TEST_VAULT_PASSWORD; it holds one login and has a recovery key. */
const TEST_VAULT = resolve(import.meta.dirname, "../crates/vault-core/tests/vectors/v1_recovery.vault");
export const TEST_VAULT_PASSWORD = "correct horse battery staple";
const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";
/** Generous: unlocking runs Argon2, and CI machines are slow. */
const TIMEOUT_MS = 30_000;
/** Longer than the Edge driver's own 60 s limit, so its error gets through. */
const REQUEST_TIMEOUT_MS = 120_000;

/**
 * Evaluate `expression` in PowerShell, with `$window` as the app's window.
 * Found by its class, since the app also has windows that count as visible
 * but show nothing, and Windows may take one of those for its main window.
 */
function onWindow(expression: string): boolean {
  const script = `
    $ErrorActionPreference = "Stop"
    Add-Type -Namespace E2e -Name User32 -MemberDefinition '
      [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string type, string title);
      [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
      [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);'
    $window = [E2e.User32]::FindWindowW("Tauri Window", "DeadBolt")
    if ($window -eq [IntPtr]::Zero) { throw "DeadBolt has no window" }
    ${expression}`;
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  return execFileSync("powershell", ["-NoProfile", "-EncodedCommand", encoded], { encoding: "utf8" }).trim() === "True";
}

/** Everything the app stores, kept away from the user's own data. */
export class Profile {
  readonly dir = mkdtempSync(join(tmpdir(), "deadbolt-e2e-"));
  readonly env: NodeJS.ProcessEnv;
  private readonly config: string;

  constructor() {
    this.env = {
      ...process.env,
      XDG_CONFIG_HOME: join(this.dir, "config"),
      XDG_DATA_HOME: join(this.dir, "data"),
      XDG_CACHE_HOME: join(this.dir, "cache"),
    };
    if (WINDOWS) {
      // Windows looks these folders up without the environment, so the app
      // can't be redirected: only run where there is no real profile.
      if (!process.env.CI) throw new Error("On Windows these tests would use your real profile. Run them in CI.");
      this.config = join(process.env.APPDATA!, APP_ID);
    } else {
      this.config = join(this.env.XDG_CONFIG_HOME!, APP_ID);
      this.isolateRuntimeDir();
    }
    // So that there is a browser to register the helper with.
    if (!WINDOWS) mkdirSync(join(this.env.XDG_CONFIG_HOME!, "chromium"), { recursive: true });
    // No update check: the tests must not depend on the network.
    mkdirSync(this.config, { recursive: true });
    this.configure();
  }

  private configure(settings: object = {}) {
    writeFileSync(join(this.config, "config.json"), JSON.stringify({ checkForUpdates: false, keepRunningExplained: true, ...settings }));
  }

  /**
   * Make a copy of the test vault the one the app offers to unlock, and
   * return its path. Vault files are chosen in native dialogs, which
   * WebDriver can't reach and the app has no way around. Call before
   * starting the app.
   */
  addVault(): string {
    const vault = join(this.dir, "test.vault");
    copyFileSync(TEST_VAULT, vault);
    this.configure({ lastVaultPath: vault });
    return vault;
  }

  /**
   * A keyring started for the tests looks in the runtime folder, finds the
   * user's own and quits, so give it an empty one. The Wayland socket lives
   * there too: point to it by its full path.
   */
  private isolateRuntimeDir() {
    const { XDG_RUNTIME_DIR: real, WAYLAND_DISPLAY: display } = process.env;
    if (real && display) this.env.WAYLAND_DISPLAY = resolve(real, display);
    this.env.XDG_RUNTIME_DIR = join(this.dir, "run");
    mkdirSync(this.env.XDG_RUNTIME_DIR, { mode: 0o700 });
    delete this.env.GNOME_KEYRING_CONTROL;
  }

  get logFile() {
    return join(this.dir, "driver.log");
  }

  /** The end of what the WebDriver server and the app printed. */
  log(): string {
    return existsSync(this.logFile) ? readFileSync(this.logFile, "utf8").slice(-3000) : "(no driver output)";
  }

  async remove() {
    for (let left = 25; ; left--) {
      try {
        return rmSync(this.dir, { recursive: true, force: true });
      } catch (e) {
        // Files stay busy for a moment after the app stops, and so does the
        // desktop portal's mount in the runtime folder.
        if (left === 0) throw e;
        await sleep(200);
      }
    }
  }
}

/** Everything started for one run of the app. */
class Processes {
  private readonly running: ChildProcess[] = [];
  private readonly profile: Profile;
  private fail!: (e: Error) => void;
  /** Rejects when any of them fails to start or exits by itself. */
  readonly failed = new Promise<never>((_, reject) => (this.fail = reject));

  constructor(profile: Profile) {
    this.profile = profile;
    this.failed.catch(() => {}); // they also exit when stopped on purpose
  }

  start(cmd: string, ...args: string[]) {
    const log = openSync(this.profile.logFile, "a");
    // Its own process group, so stopping it also stops what it started.
    const child = spawn(cmd, args, { env: this.profile.env, stdio: ["ignore", log, log], detached: !WINDOWS });
    closeSync(log);
    child.once("error", (e) => this.fail(new Error(`couldn't start ${cmd}: ${e.message}`)));
    child.once("exit", (code) => this.fail(new Error(`${cmd} exited early (${code})`)));
    this.running.push(child);
  }

  async stop() {
    for (const child of this.running.splice(0).reverse()) {
      if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) continue;
      const exited = new Promise((done) => child.once("exit", done));
      if (WINDOWS) spawnSync("taskkill", ["/pid", String(child.pid), "/t", "/f"]);
      else process.kill(-child.pid);
      await exited;
    }
  }
}

/** The browser's side of a connection to the helper. */
export class Helper {
  private readonly child;
  private readonly output: AsyncIterator<Buffer>;
  private received = Buffer.alloc(0);

  constructor(path: string, env: NodeJS.ProcessEnv) {
    this.child = spawn(path, { env, stdio: ["pipe", "pipe", "ignore"], timeout: TIMEOUT_MS });
    this.output = this.child.stdout[Symbol.asyncIterator]();
  }

  async ask(request: object): Promise<Record<string, any>> {
    const body = Buffer.from(JSON.stringify(request));
    const length = Buffer.alloc(4);
    length.writeUInt32LE(body.length);
    this.child.stdin.write(Buffer.concat([length, body]));
    while (this.received.length < 4 || this.received.length < 4 + this.received.readUInt32LE()) {
      const { value, done } = await this.output.next();
      if (done) throw new Error("the helper ended without an answer");
      this.received = Buffer.concat([this.received, value]);
    }
    const end = 4 + this.received.readUInt32LE();
    const answer = JSON.parse(this.received.subarray(4, end).toString());
    this.received = this.received.subarray(end);
    return answer;
  }

  /** Disconnect, as when the browser is done. Its helper must end by itself. */
  async close() {
    if (this.child.exitCode !== null) return;
    const exited = new Promise((done) => this.child.once("exit", done));
    this.child.stdin.end();
    await exited;
  }
}

export class App {
  private readonly processes: Processes;
  private readonly session: string;
  private readonly profile: Profile;

  private constructor(profile: Profile, processes: Processes, session: string) {
    this.profile = profile;
    this.processes = processes;
    this.session = session;
  }

  static async start(profile: Profile, application = APP): Promise<App> {
    if (!existsSync(application)) throw new Error(`${application} not found: build it first (see CLAUDE.md)`);
    const processes = new Processes(profile);
    const ready = () => until("the WebDriver server", () => request("GET", "/status").then(() => true));
    const startSession = async (): Promise<unknown> => {
      if (WINDOWS) {
        const { NATIVE_DRIVER, WEBVIEW2_DEBUG_PORT } = process.env; // both from ci.yml
        if (!NATIVE_DRIVER || !WEBVIEW2_DEBUG_PORT) throw new Error("NATIVE_DRIVER and WEBVIEW2_DEBUG_PORT must be set");
        const debuggerAddress = `127.0.0.1:${WEBVIEW2_DEBUG_PORT}`;
        processes.start(application);
        await until("WebView2's debugging port", async () => (await fetch(`http://${debuggerAddress}/json/version`)).ok);
        processes.start(NATIVE_DRIVER, `--port=${PORT}`);
        await ready();
        return request("POST", "/session", {
          capabilities: { alwaysMatch: { browserName: "webview2", "ms:edgeOptions": { debuggerAddress } } },
        });
      }
      // A private D-Bus session, so the app can't reach the user's keyring.
      const ports = ["--port", String(PORT), "--native-port", String(PORT + 1)];
      processes.start("dbus-run-session", "--", "tauri-driver", ...ports);
      await ready();
      return request("POST", "/session", {
        capabilities: { alwaysMatch: { "tauri:options": { application } } },
      });
    };
    try {
      const { sessionId } = (await Promise.race([processes.failed, startSession()])) as { sessionId: string };
      return new App(profile, processes, sessionId);
    } catch (e) {
      await processes.stop();
      annotate("The app didn't start", `${describe(e)}\n${profile.log()}`);
      throw e;
    }
  }

  /** Whether the window is shown, minimized or not. */
  async windowVisible(): Promise<boolean> {
    // WebView2 isn't told that its window is hidden, so the page can't say.
    if (WINDOWS) return onWindow("[E2e.User32]::IsWindowVisible($window)");
    return (await this.execute("return document.visibilityState")) === "visible";
  }

  /**
   * Close the window the way its close button does. False if that can't be
   * done here: on Linux it needs X11.
   */
  closeWindow(): boolean {
    if (WINDOWS) {
      const WM_CLOSE = 0x10;
      if (!onWindow(`[E2e.User32]::PostMessageW($window, ${WM_CLOSE}, 0, 0)`)) throw new Error("closing the window failed");
      return true;
    }
    const { env } = this.profile;
    if (env.WAYLAND_DISPLAY) return false;
    const { status, stderr } = spawnSync("python3", [CLOSE_WINDOW], { env, encoding: "utf8" });
    if (status === 3) return false;
    if (status !== 0) throw new Error(`closing the window failed: ${stderr}`);
    return true;
  }

  /**
   * Start the browser's helper from where the app registered it, and talk to
   * it like a browser does. Null if it isn't registered.
   */
  static helper(profile: Profile): Helper | null {
    let manifest = join(profile.env.XDG_CONFIG_HOME!, `chromium/NativeMessagingHosts/${APP_ID}.json`);
    if (WINDOWS) {
      const key = `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${APP_ID}`;
      const { status, stdout } = spawnSync("reg", ["query", key, "/ve"], { encoding: "utf8" });
      if (status !== 0) return null;
      manifest = /REG_SZ\s+(.+)/.exec(stdout)![1].trim();
    }
    if (!existsSync(manifest)) return null;
    const { path } = JSON.parse(readFileSync(manifest, "utf8")) as { path: string };
    // Chrome can start it through cmd.exe, which doesn't take these.
    if (path.startsWith("\\\\?\\")) throw new Error(`cmd.exe can't start ${path}`);
    return new Helper(path, profile.env);
  }

  /** Start the app once more, and return its exit code. */
  static async startAgain(profile: Profile): Promise<number | null> {
    const second = spawn(APP, { env: profile.env, stdio: "ignore", timeout: TIMEOUT_MS });
    return new Promise((done, fail) => second.once("error", fail).once("exit", done));
  }

  async stop() {
    try {
      await this.call("DELETE", "");
    } finally {
      await this.kill();
    }
  }

  /** Stop without ending the WebDriver session, for when the app it drove has restarted. */
  kill() {
    return this.processes.stop();
  }

  private call(method: string, path: string, body?: object) {
    return request(method, `/session/${this.session}${path}`, body);
  }

  private async find(xpath: string): Promise<string | undefined> {
    const found = (await this.call("POST", "/elements", { using: "xpath", value: xpath })) as Record<string, string>[];
    return found[0]?.[ELEMENT];
  }

  /** Wait for an element, then act on it; retried if a re-render replaces it. */
  private act(xpath: string, action: (id: string) => Promise<unknown>) {
    return until(xpath, async () => {
      const id = await this.find(xpath);
      if (!id) return false;
      await action(id);
      return true;
    });
  }

  click(xpath: string) {
    return this.act(xpath, (id) => this.call("POST", `/element/${id}/click`, {}));
  }

  button(text: string) {
    return this.click(`//button[normalize-space()='${text}'][not(@disabled)]`);
  }

  async type(xpath: string, text: string) {
    await this.act(xpath, (id) => this.call("POST", `/element/${id}/clear`, {}));
    await this.act(xpath, (id) => this.call("POST", `/element/${id}/value`, { text }));
  }

  /** The visible text of the page. */
  async text(): Promise<string> {
    const body = await this.find("//body");
    return (await this.call("GET", `/element/${body}/text`)) as string;
  }

  async see(text: string | RegExp) {
    await until(`${text} on the page`, async () => {
      const page = await this.text();
      return typeof text === "string" ? page.includes(text) : text.test(page);
    });
  }

  async source(): Promise<string> {
    return (await this.call("GET", "/source")) as string;
  }

  refresh() {
    return this.call("POST", "/refresh", {});
  }

  /** Run a script in the page, as an attacker who controls it could. */
  execute(script: string, ...args: unknown[]) {
    return this.call("POST", "/execute/sync", { script, args });
  }

  /** Call a Rust command the way the UI does. Rejections come back as `error`. */
  invoke(cmd: string, args: object = {}) {
    const script = `const [cmd, args, done] = arguments;
      window.__TAURI_INTERNALS__.invoke(cmd, args).then((ok) => done({ ok }), (error) => done({ error }));`;
    return this.call("POST", "/execute/async", { script, args: [cmd, args] }) as Promise<{
      ok?: unknown;
      error?: unknown;
    }>;
  }
}

/** An error with its chain of causes. */
export function describe(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  return e.cause === undefined ? e.message : `${e.message}\n  because: ${describe(e.cause)}`;
}

/** Report a failure on the GitHub run page, readable without opening the log. */
export function annotate(title: string, message: string) {
  if (process.env.GITHUB_ACTIONS) {
    const escaped = message.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
    console.log(`::error title=${title}::${escaped}`);
  } else {
    console.error(`${title}: ${message}`);
  }
}

async function request(method: string, path: string, body?: object): Promise<unknown> {
  const response = await fetch(`http://127.0.0.1:${PORT}${path}`, {
    method,
    body: body && JSON.stringify(body),
    headers: { "Content-Type": "application/json" },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const { value } = (await response.json()) as { value: unknown };
  if (!response.ok) throw new Error(`${method} ${path}: ${JSON.stringify(value)}`);
  return value;
}

export async function until(what: string, check: () => Promise<boolean>) {
  const deadline = Date.now() + TIMEOUT_MS;
  let last: unknown;
  while (Date.now() < deadline) {
    try {
      if (await check()) return;
      last = undefined;
    } catch (e) {
      last = e;
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}`, { cause: last });
}
