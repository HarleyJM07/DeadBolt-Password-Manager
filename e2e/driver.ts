// Starts the real app under tauri-driver with a throwaway profile, and a
// small W3C WebDriver client to operate it.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const WINDOWS = process.platform === "win32";
const APP_ID = "io.github.harleyjm07.deadbolt";
const APP = resolve(import.meta.dirname, "../target/debug", WINDOWS ? "deadbolt.exe" : "deadbolt");
const PORT = 4544;
const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";
/** Generous: unlocking runs Argon2, and CI machines are slow. */
const TIMEOUT_MS = 30_000;
/** Longer than the Edge driver's own 60 s limit, so its error gets through. */
const REQUEST_TIMEOUT_MS = 120_000;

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
    }
    // No update check: the tests must not depend on the network.
    mkdirSync(this.config, { recursive: true });
    writeFileSync(join(this.config, "config.json"), JSON.stringify({ checkForUpdates: false }));
  }

  get logFile() {
    return join(this.dir, "driver.log");
  }

  /** The end of what tauri-driver, the native driver and the app printed. */
  log(): string {
    return existsSync(this.logFile) ? readFileSync(this.logFile, "utf8").slice(-3000) : "(no driver output)";
  }

  remove() {
    rmSync(this.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

export class App {
  private readonly driver: ChildProcess;
  private readonly session: string;

  private constructor(driver: ChildProcess, session: string) {
    this.driver = driver;
    this.session = session;
  }

  static async start(profile: Profile): Promise<App> {
    if (!existsSync(APP)) throw new Error(`${APP} not found: run "npx tauri build --debug --no-bundle" first`);
    const args = ["--port", String(PORT), "--native-port", String(PORT + 1)];
    // Otherwise found on the PATH. Not GitHub's EDGEWEBDRIVER: that is set on
    // Linux too, and matches Edge rather than the WebView2 runtime.
    if (process.env.NATIVE_DRIVER) args.push("--native-driver", process.env.NATIVE_DRIVER);
    // A private D-Bus session, so the app can't reach the user's keyring.
    const [cmd, ...rest] = WINDOWS ? ["tauri-driver", ...args] : ["dbus-run-session", "--", "tauri-driver", ...args];
    const log = openSync(profile.logFile, "a");
    const driver = spawn(cmd, rest, { env: profile.env, stdio: ["ignore", log, log], detached: !WINDOWS });
    closeSync(log);
    const failed = new Promise<never>((_, reject) => {
      driver.once("error", (e) => reject(new Error(`couldn't start ${cmd}: ${e.message}`)));
      driver.once("exit", (code) => reject(new Error(`tauri-driver exited early (${code})`)));
    });
    failed.catch(() => {}); // it also exits when stopped on purpose
    // Where CI makes WebView2 listen (see ci.yml). Naming the port makes the
    // Edge driver connect to it instead of waiting for WebView2 to announce one.
    const port = process.env.WEBVIEW2_DEBUG_PORT;
    const appArgs = port ? [`--remote-debugging-port=${port}`] : [];
    try {
      await Promise.race([failed, until("tauri-driver to start", () => request("GET", "/status").then(() => true))]);
      const { sessionId } = (await Promise.race([
        failed,
        request("POST", "/session", {
          capabilities: { alwaysMatch: { "tauri:options": { application: APP, args: appArgs } } },
        }),
      ])) as { sessionId: string };
      return new App(driver, sessionId);
    } catch (e) {
      kill(driver);
      annotate("The app didn't start", `${describe(e)}\n${profile.log()}`);
      throw e;
    }
  }

  async stop() {
    try {
      await this.call("DELETE", "");
    } finally {
      const exited = new Promise((done) => this.driver.once("exit", done));
      kill(this.driver);
      await exited;
    }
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

async function until(what: string, check: () => Promise<boolean>) {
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

/** tauri-driver and everything it started. */
function kill(driver: ChildProcess) {
  if (driver.pid === undefined || driver.exitCode !== null) return;
  if (WINDOWS) spawnSync("taskkill", ["/pid", String(driver.pid), "/t", "/f"]);
  else process.kill(-driver.pid);
}
