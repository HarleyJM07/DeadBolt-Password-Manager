// The connection to DeadBolt, through its helper. The messages mirror
// src-tauri/src/browser.rs by hand (SPEC.md §12, "Messages").

const HOST = "io.github.harleyjm07.deadbolt";
export const PROTOCOL = 1;

type Request =
  | { hello: { version: number; token: string | null } }
  | { connect: { browser: string } }
  | { show: object }
  | { match: { page: string } }
  | { fill: { page: string; login: string; username: boolean; password: boolean } };

export interface Login {
  id: string;
  title: string;
  username: string;
}

/** Every answer has exactly one of these. */
export interface Answer {
  done?: object;
  ready?: object;
  connected?: { token: string };
  logins?: { logins: Login[]; more: boolean };
  filled?: { username: string | null; password: string | null };
  otherVersion?: { version: number };
  turnedOff?: object;
  notConnected?: object;
  locked?: object;
  unsafePage?: object;
  noSuchLogin?: object;
  denied?: object;
  expired?: object;
  busy?: object;
  badRequest?: object;
  notRunning?: object;
}

/** Chrome found no helper that this extension may start. */
export class NotInstalled extends Error {}

/**
 * While this is open, Chrome keeps the service worker running, which is what
 * lets a fill go on after the popup has closed. Close it as soon as possible:
 * DeadBolt can't be updated on Windows while its helper runs.
 */
export class DeadBolt {
  private readonly port = chrome.runtime.connectNative(HOST);
  private waiting: PromiseWithResolvers<Answer> | null = null;
  private ended: Error | null = null;

  constructor() {
    this.port.onMessage.addListener((answer: Answer) => {
      this.waiting?.resolve(answer);
      this.waiting = null;
    });
    this.port.onDisconnect.addListener(() => {
      const reason = chrome.runtime.lastError?.message ?? "disconnected";
      this.end(/host not found|forbidden/.test(reason) ? new NotInstalled(reason) : new Error(reason));
    });
  }

  private end(error: Error) {
    this.ended ??= error;
    this.waiting?.reject(this.ended);
    this.waiting = null;
  }

  /** One at a time. DeadBolt itself gives up on a question after 45 seconds. */
  ask(request: Request): Promise<Answer> {
    if (this.ended) return Promise.reject(this.ended);
    if (this.waiting) return Promise.reject(new Error("another request is open"));
    this.waiting = Promise.withResolvers<Answer>();
    const { promise } = this.waiting;
    this.port.postMessage(request);
    return promise;
  }

  close() {
    this.port.disconnect(); // Chrome doesn't tell the side that does this
    this.end(new Error("closed"));
  }
}
