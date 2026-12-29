import type { Login } from "./deadbolt.ts";

/** What the popup shows. The service worker decides; the popup only draws. */
export type View =
  | { kind: "message"; text: string; action?: "connect" | "show" }
  | { kind: "logins"; site: string; logins: Login[]; more: boolean }
  /** Done: nothing more to show. */
  | { kind: "filled" };

/** What the user does in the popup. */
export type Command = { start: { tabId: number } } | { connect: object } | { show: object } | { fill: { login: string } };

export const POPUP = "popup";
