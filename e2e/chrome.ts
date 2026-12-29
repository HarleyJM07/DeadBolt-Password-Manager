// Starts Chrome with the unpacked extension and operates it through the
// DevTools protocol. WebDriver can't click an extension's button, which is
// what lets it at a page.

import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import type { Readable, Writable } from "node:stream";
import { until } from "./driver.ts";

const CANDIDATES = [
  process.env.CHROME,
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  `${process.env.ProgramFiles}\\Google\\Chrome\\Application\\chrome.exe`,
];

const TIMEOUT_MS = 20_000;

type Params = Record<string, any>;

export class Chrome {
  private readonly child: ChildProcess;
  private readonly input: Writable;
  private readonly waiting = new Map<number, PromiseWithResolvers<Params>>();
  private lastId = 0;
  extension = "";

  /** `profile` is Chrome's own folder, which also names the helper on Linux. */
  static async start(profile: string, extension: string, env: NodeJS.ProcessEnv): Promise<Chrome> {
    const path = CANDIDATES.find((p) => p && existsSync(p));
    if (!path) throw new Error("No Chrome found. Set CHROME to its path.");
    const chrome = new Chrome(path, profile, env);
    ({ id: chrome.extension } = await chrome.send("Extensions.loadUnpacked", { path: extension }));
    return chrome;
  }

  private constructor(path: string, profile: string, env: NodeJS.ProcessEnv) {
    const args = [
      "--headless=new",
      `--user-data-dir=${profile}`,
      "--remote-debugging-pipe",
      "--enable-unsafe-extension-debugging",
      // Keep off the developer's keyring, and off the network.
      "--password-store=basic",
      "--disable-background-networking",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ];
    this.child = spawn(path, args, { env: { ...env, DBUS_SESSION_BUS_ADDRESS: "unix:path=/nonexistent" }, stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
    let log = "";
    this.child.stderr!.on("data", (text) => (log = (log + text).slice(-2000)));
    this.input = this.child.stdio[3] as Writable;
    let rest = "";
    (this.child.stdio[4] as Readable).setEncoding("utf8").on("data", (chunk: string) => {
      const messages = (rest + chunk).split("\0");
      rest = messages.pop()!;
      for (const text of messages) {
        const { id, result, error } = JSON.parse(text) as Params;
        const wait = this.waiting.get(id);
        this.waiting.delete(id);
        if (error) wait?.reject(new Error(error.message));
        else wait?.resolve(result);
      }
    });
    const ended = (why: string) => {
      for (const wait of this.waiting.values()) wait.reject(new Error(`Chrome ${why}\n${log}`));
      this.waiting.clear();
    };
    this.input.on("error", () => {}); // it also ends then
    this.child.once("error", (e) => ended(e.message)).once("exit", (code) => ended(`ended (${code})`));
  }

  send(method: string, params: object = {}, sessionId?: string): Promise<Params> {
    const id = ++this.lastId;
    const wait = Promise.withResolvers<Params>();
    this.waiting.set(id, wait);
    const timer = setTimeout(() => wait.reject(new Error(`${method} took too long`)), TIMEOUT_MS);
    wait.promise.finally(() => clearTimeout(timer)).catch(() => {});
    this.input.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    return wait.promise;
  }

  async targets(type: string): Promise<Params[]> {
    const { targetInfos } = await this.send("Target.getTargets", { filter: [{ type }] });
    return targetInfos;
  }

  /** Open a page in a new tab. */
  async open(url: string): Promise<Page> {
    const blank = `about:blank#${++this.lastId}`;
    await this.send("Target.createTarget", { url: blank });
    const { session } = await this.attach("page", (t) => t.url === blank, "the new page");
    // The tab around the page is what the extension's button works on.
    const tab = (await this.targets("tab")).find((t) => t.url === blank)!.targetId;
    const { errorText } = await this.send("Page.navigate", { url }, session);
    if (errorText) throw new Error(`${url}: ${errorText}`);
    const page = new Page(this, session, tab);
    await until(`${url} to load`, async () => (await page.run("location.href + document.readyState")) === `${url}complete`);
    return page;
  }

  /** Click the extension's button in a tab. */
  async popup(page: Page): Promise<Page> {
    const url = `chrome-extension://${this.extension}/popup.html`;
    const old = new Set((await this.targets("page")).filter((t) => t.url === url).map((t) => t.targetId));
    await this.send("Extensions.triggerAction", { id: this.extension, targetId: page.tab });
    return this.attach("page", (t) => t.url === url && !old.has(t.targetId), "the popup");
  }

  /** The mark and the tooltip on the extension's button, for the active tab. */
  async mark(): Promise<{ text: string; title: string }> {
    const worker = await this.attach("service_worker", (t) => t.url.includes(this.extension), "the service worker");
    return (await worker.run(`(async () => {
      const [{ id: tabId }] = await chrome.tabs.query({ active: true });
      return { text: await chrome.action.getBadgeText({ tabId }), title: await chrome.action.getTitle({ tabId }) };
    })()`)) as { text: string; title: string };
  }

  private async attach(type: string, which: (target: Params) => boolean, what: string): Promise<Page> {
    let target: Params | undefined;
    await until(what, async () => !!(target = (await this.targets(type)).find(which)));
    const { sessionId } = await this.send("Target.attachToTarget", { targetId: target!.targetId, flatten: true });
    return new Page(this, sessionId, target!.targetId);
  }

  async stop() {
    if (this.child.exitCode !== null) return;
    const exited = new Promise((done) => this.child.once("exit", done));
    this.send("Browser.close").catch(() => {});
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 5000);
    await exited;
    clearTimeout(timer);
  }
}

export class Page {
  private readonly chrome: Chrome;
  readonly session: string;
  /** The ID of its tab, or of the popup itself. */
  readonly tab: string;

  constructor(chrome: Chrome, session: string, tab: string) {
    this.chrome = chrome;
    this.session = session;
    this.tab = tab;
  }

  /** Evaluate a script in the page. */
  async run(expression: string): Promise<unknown> {
    const { result, exceptionDetails } = await this.chrome.send(
      "Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true, userGesture: true },
      this.session,
    );
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  }

  text(): Promise<string> {
    return this.run("document.body.innerText") as Promise<string>;
  }

  async see(text: string) {
    let seen = "";
    await until(`"${text}" (instead of "${seen}")`, async () => (seen = await this.text()).includes(text)).catch((e) => {
      throw new Error(`waited for "${text}", saw "${seen}"`, { cause: e });
    });
  }

  async button(text: string) {
    const find = `[...document.querySelectorAll("button")].find((b) => b.innerText.includes(${JSON.stringify(text)}))`;
    await until(`the button ${text}`, async () => (await this.run(`!!${find}`)) === true);
    await this.run(`${find}.click()`);
  }

  async close() {
    await this.chrome.send("Target.closeTarget", { targetId: this.tab }).catch(() => {});
  }

  /** Whether it is still open. */
  async isOpen() {
    return (await this.chrome.targets("page")).some((t) => t.targetId === this.tab);
  }
}
