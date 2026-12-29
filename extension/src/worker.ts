// The service worker: talks to DeadBolt and to the page, for the popup.
//
// The popup closes as soon as DeadBolt's window comes up to ask something,
// so what it started has to go on here.

import { DeadBolt, NotInstalled, PROTOCOL, type Answer } from "./deadbolt.ts";
import { onPage, type PageReport, type Values } from "./page.ts";
import { POPUP, type Command, type View } from "./view.ts";

// The token connects this browser to DeadBolt. By default, code that runs in
// web pages could read it too.
const storageReady = chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

/** Ends what is going on, and tells the user why. */
class Stop extends Error {
  readonly view: View;
  constructor(text: string, action?: "connect" | "show") {
    super(text);
    this.view = { kind: "message", text, action };
  }
}

/** Why DeadBolt didn't do it. */
function refusal(answer: Answer): Stop {
  if (answer.notRunning) return new Stop("DeadBolt isn't running. Start it, then try again.");
  if (answer.turnedOff) return new Stop("Turn on “Fill logins in Chrome and Chromium” in DeadBolt's settings first.");
  if (answer.notConnected) {
    // The store wants this said here, not only in the privacy policy.
    return new Stop(
      "This browser isn't connected to DeadBolt yet. Once it is, clicking this button tells DeadBolt, on this computer, which site you are on. The login you choose is then filled into the page. The extension sends nothing over the internet and doesn't keep your logins.",
      "connect",
    );
  }
  if (answer.locked) return new Stop("DeadBolt is locked. Unlock it, then try again.", "show");
  if (answer.unsafePage) return new Stop("DeadBolt only fills secure (https) pages, and none that their site keeps in a sandbox.");
  if (answer.noSuchLogin) return new Stop("That login isn't for this site any more.");
  if (answer.denied) return new Stop("You didn't allow it in DeadBolt.");
  if (answer.expired) return new Stop("DeadBolt got no answer from you. Try again.");
  if (answer.busy) return new Stop("DeadBolt is already asking you something. Answer that first.", "show");
  if (answer.otherVersion) {
    const older = answer.otherVersion.version < PROTOCOL ? "DeadBolt" : "this extension";
    return new Stop(`Update ${older}: the two don't work together.`);
  }
  return new Stop("Something went wrong. Try again.");
}

function browserName(): string {
  // Chromium's own type definitions don't have this yet.
  const { userAgentData } = navigator as { userAgentData?: { brands: { brand: string }[] } };
  const brands = userAgentData?.brands.map((b) => b.brand) ?? [];
  return brands.find((b) => b !== "Chromium" && !/not.*brand/i.test(b)) ?? "Chromium";
}

/** One opened popup, and what it started. */
class Session {
  private readonly popup: chrome.runtime.Port;
  private popupOpen = true;
  private busy = false;
  private deadbolt: DeadBolt | null = null;
  private tabId = 0;
  private page: (PageReport & { documentId: string }) | null = null;

  constructor(popup: chrome.runtime.Port) {
    this.popup = popup;
    popup.onMessage.addListener((command: Command) => void this.handle(command));
    popup.onDisconnect.addListener(() => {
      this.popupOpen = false;
      if (!this.busy) this.close();
    });
  }

  private close() {
    this.deadbolt?.close();
    this.deadbolt = null;
  }

  private async handle(command: Command) {
    if (this.busy) return;
    this.busy = true;
    let view: View;
    try {
      view = await this.run(command);
    } catch (e) {
      this.close();
      if (e instanceof Stop) view = e.view;
      else if (e instanceof NotInstalled) {
        view = new Stop(
          "This browser can't reach DeadBolt. Install and start it, and turn on “Fill logins in Chrome and Chromium” in its settings.",
        ).view;
      } else view = refusal({}).view;
    }
    this.busy = false;
    if (this.popupOpen) this.show(view);
    else {
      this.close();
      if (view.kind === "message") void this.mark(view.text);
    }
  }

  private show(view: View) {
    this.popup.postMessage(view);
  }

  /** With the popup gone, a mark on the button says that it didn't work. */
  private async mark(text: string | null) {
    const { tabId } = this;
    try {
      await chrome.action.setBadgeText({ tabId, text: text === null ? "" : "!" });
      await chrome.action.setTitle({ tabId, title: text ?? "" });
    } catch {
      // The tab is gone.
    }
  }

  private async run(command: Command): Promise<View> {
    if ("start" in command) {
      this.tabId = command.start.tabId;
      void this.mark(null);
      await this.greet();
      return this.look();
    }
    if ("show" in command) {
      const answer = await this.open().ask({ show: {} });
      if (!answer.done) throw refusal(answer);
      return { kind: "message", text: "Continue in DeadBolt, then try again here." };
    }
    if ("connect" in command) {
      this.show({ kind: "message", text: "Waiting for your answer in DeadBolt…" });
      await this.greet(true);
      const answer = await this.open().ask({ connect: { browser: browserName() } });
      if (!answer.connected) throw refusal(answer);
      await storageReady;
      await chrome.storage.local.set({ token: answer.connected.token });
      return this.look();
    }
    this.show({ kind: "message", text: "Filling… DeadBolt may ask you first." });
    return this.fill(command.fill.login);
  }

  private open(): DeadBolt {
    return (this.deadbolt ??= new DeadBolt());
  }

  /** The first message of a connection. `anew`: to get a new token. */
  private async greet(anew = false) {
    this.close();
    await storageReady;
    const { token } = await chrome.storage.local.get<{ token?: string }>("token");
    const answer = await this.open().ask({ hello: { version: PROTOCOL, token: anew ? null : (token ?? null) } });
    if (answer.ready || (anew && answer.notConnected)) return;
    if (answer.notConnected) await chrome.storage.local.remove("token");
    throw refusal(answer);
  }

  /** See what the page has, and which logins are for it. */
  private async look(): Promise<View> {
    this.page = await this.inPage(null, crypto.randomUUID(), null);
    if (!this.page) throw new Stop("DeadBolt can't fill logins on this page.");
    const { origin, username, password, insecure } = this.page;
    const answer = await this.open().ask({ match: { page: origin } });
    if (!answer.logins) throw refusal(answer);
    const site = URL.parse(origin)?.host ?? origin;
    const { logins, more } = answer.logins;
    if (logins.length === 0) {
      throw new Stop(`No login for ${site}. If you have one, add ${site} to its websites in DeadBolt.`);
    }
    if (!username && !password) throw new Stop("There is no login form on this page that DeadBolt can fill.");
    if (insecure) throw new Stop("This page would send your password without encryption, so DeadBolt doesn't fill it.");
    return { kind: "logins", site, logins, more };
  }

  private async fill(login: string): Promise<View> {
    const { page } = this;
    if (!page) throw refusal({});
    const { origin, username, password, documentId, visit } = page;
    const answer = await this.open().ask({ fill: { page: origin, login, username, password } });
    if (!answer.filled) throw refusal(answer);
    if (answer.filled.username === null && answer.filled.password === null) {
      throw new Stop("That login has nothing saved for the fields on this page.");
    }
    // Into the very document that was looked at, or not at all.
    const now = await this.inPage(answer.filled, visit, documentId);
    if (!now || now.visit !== visit || now.insecure || now.username !== username || now.password !== password) {
      throw new Stop("The page changed in the meantime. Try again.");
    }
    return { kind: "filled" };
  }

  /** Null if Chrome doesn't allow it, or that document is gone. */
  private async inPage(values: Values | null, visit: string, documentId: string | null) {
    const { tabId } = this;
    // Without either, this is the top document only, not embedded frames.
    const target = documentId === null ? { tabId } : { tabId, documentIds: [documentId] };
    try {
      const [done] = await chrome.scripting.executeScript({ target, func: onPage, args: [values, visit] });
      return done?.result ? { ...done.result, documentId: done.documentId } : null;
    } catch {
      return null;
    }
  }
}

chrome.runtime.onConnect.addListener((port) => {
  // Not from code in a web page, which has the same way to connect.
  const fromPopup = port.name === POPUP && port.sender?.url === chrome.runtime.getURL("popup.html");
  if (fromPopup) new Session(port);
  else port.disconnect();
});
