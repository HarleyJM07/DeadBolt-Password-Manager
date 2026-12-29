// The browser extension end to end: a real Chrome, the real helper and the
// real app, against pages served from this computer.
//
//   npx tauri build --debug --no-bundle && npm run e2e:extension
//
// Uses Chrome or Chromium from its usual place, or from $CHROME. On Linux,
// Chrome from Google and "Chrome for Testing" both work.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { Chrome, type Page } from "./chrome.ts";
import { App, Profile, TEST_VAULT_PASSWORD as PASSWORD, annotate, describe, until } from "./driver.ts";

const EXTENSION = resolve(import.meta.dirname, "../extension/dist");
const SECRET = "s3cret for the page";
const HOSTILE = "<img src=x onerror=alert(1)>";

const LOGIN = "<input name=user><input type=password name=pw>";
/** Closed, so that not even the page's own scripts can look inside. */
const shadow = (html: string, slotted = "", attributes = "") =>
  `<in-shadow ${attributes} data-html="${html.replaceAll("&", "&amp;").replaceAll('"', "&quot;")}">${slotted}</in-shadow>`;
const PAGES: Record<string, string> = {
  login: `<input type=search name=q><form action="/submitted">${LOGIN}<button>Sign in</button></form>`,
  // The form has a field called "action", as WordPress has, and "children", as for travel.
  "first-step": `<input type=search name=q><form action="/submitted"><input type=hidden name=action><input type=hidden name=children><input type=email name=mail></form>`,
  "second-step": `<form><input name=user type=hidden><input type=password name=pw></form>`,
  hidden: `<form><input name=user><input type=password name=pw>
    <input type=password name=trap1 style="display:none"><input type=password name=trap2 style="opacity:0">
    <input type=password name=trap3 style="position:absolute;left:-9999px"><input type=password name=trap4 style="width:1px;height:1px;padding:0;border:0">
    <input type=password name=trap5 disabled></form>`,
  "sign-up": `<form>${LOGIN}<input type=password name=again></form>`,
  "change-password": `<form><input type=password name=old autocomplete=current-password>
    <input type=password name=pw autocomplete=new-password><input type=password name=again autocomplete=new-password></form>`,
  frame: `<iframe src="/login?framed"></iframe>`,
  "to-http": `<form action="http://example.com/login">${LOGIN}</form>`,
  // The button's address counts, not the form's.
  "button-to-http": `<form action="/submitted">${LOGIN}<button formaction="http://example.com/login">Go</button></form>`,
  "image-to-http": `<form action="/submitted">${LOGIN}<input type=image alt=Go formaction="http://example.com/login"></form>`,
  "outer-button-to-http": `<form id=f action="/submitted">${LOGIN}</form><button form=f formaction="http://example.com/login">Go</button>`,
  "shadow-button-to-http": `<form action="/submitted">${LOGIN}${shadow(`<button formaction="http://example.com/login">Go</button>`)}</form>`,
  // Neither of these sends the login.
  "other-button-to-http": `<form>${LOGIN}<button type=button formaction="http://example.com/login">Show</button></form>
    <form><button formaction="http://example.com/search">Search</button></form>`,
  // Someone else's page, which the site serves with SANDBOX.
  sandboxed: `<form>${LOGIN}</form>`,
  search: `<input type=search name=q><input name=q2>`,
  // Everything in one shadow root, inside another.
  shadow: shadow(shadow(`<form>${LOGIN}</form>`)),
  // Each field in its own, inside a form of the page.
  "shadow-fields": `<input name=q><form>${shadow("<input name=user>")}${shadow("<input type=password name=pw>")}</form>`,
  "shadow-hidden": `<form>${LOGIN}</form><div style="opacity:0">${shadow("<input type=password name=trap>")}</div>`,
  "shadow-sign-up": `<form>${LOGIN}${shadow("<input type=password name=again>")}</form>`,
  "shadow-slot": shadow(`<form><slot name=user></slot><input type=password name=pw></form>`, "<input name=user slot=user>"),
  "shadow-newsletter": `${shadow("<input type=email name=news>")}<form><input type=email name=mail></form>`,
  "shadow-first-step": `<input type=email name=news>${shadow("<form><input type=email name=login></form>")}`,
  "shadow-to-http": `<form action="http://example.com/login">${shadow(LOGIN)}</form>`,
  // The component names its form instead of being inside it.
  "shadow-named-to-http": `<form id=f action="http://example.com/login"></form>${shadow(LOGIN, "", "form=f")}`,
  "shadow-slot-to-http": shadow(`<form action="http://example.com/login"><slot></slot></form>`, LOGIN),
};

const SANDBOX = "sandbox allow-scripts allow-forms";

let profile: Profile;
let app: App;
let chrome: Chrome;
let server: Server;
let port: number;
let failed = false;
const requests: string[] = [];
let opened = 0;

const page = (name: string, host = "localhost") => chrome.open(`http://${host}:${port}/${name}?${++opened}`);
const values = (page: Page) =>
  page.run(`Object.fromEntries(roots.flatMap((r) => [...r.querySelectorAll("input")]).filter((i) => i.value).map((i) => [i.name, i.value]))`);
const answer = (name: string) => app.click(`//dialog//button[normalize-space()=${JSON.stringify(name)} and not(@disabled)]`);
const closed = (popup: Page) => until("the popup to close", async () => !(await popup.isOpen()));

before(async () => {
  server = createServer((req, res) => {
    requests.push(req.url!);
    const name = new URL(req.url!, "http://localhost").pathname.slice(1);
    const body = PAGES[name] ?? "nothing here";
    if (name === "sandboxed") res.setHeader("Content-Security-Policy", SANDBOX);
    // Records events, as a page made with a UI framework relies on them, and
    // shadow roots, to see what was filled in there.
    const script = `<script>
      roots = [document];
      customElements.define("in-shadow", class extends HTMLElement {
        static formAssociated = true;
        connectedCallback() {
          const root = this.attachShadow({ mode: "closed" });
          roots.push(root);
          root.innerHTML = this.dataset.html;
        }
      });
      events = []; for (const t of ["input", "change"]) addEventListener(t, (e) => events.push(t + " " + e.target.name))</script>`;
    res.setHeader("Content-Type", "text/html").end(`<!doctype html><title>Test</title>${script}${body}`);
  });
  await new Promise<void>((done) => server.listen(0, done));
  port = (server.address() as AddressInfo).port;
  profile = new Profile();
  profile.addVault();
  app = await App.start(profile);
  await app.type("//input[@id='pw']", PASSWORD);
  await app.button("Unlock");
  await app.see("All items");
  const add = async (title: string, username: string, url: string) => {
    const login = { username, urls: [url], password: SECRET };
    const input = { title, favorite: false, folderId: null, tags: [], notes: null, customFields: [], kind: { login } };
    const { error } = await app.invoke("save_entry", { id: null, input });
    assert.equal(error, undefined);
  };
  await add("Example", "someone", `localhost:${port}`);
  await add(HOSTILE, "other", `localhost:${port}`);
  await add("Elsewhere", "nobody", "https://elsewhere.example");
  // Chrome also looks for helpers in its own folder, where DeadBolt puts them.
  chrome = await Chrome.start(join(profile.dir, "config/chromium"), EXTENSION, profile.env);
});
after(async () => {
  await chrome?.stop();
  await app?.stop();
  server?.closeAllConnections();
  server?.close();
  await profile?.remove();
});

function step(name: string, run: () => Promise<void>) {
  test(name, async (t) => {
    if (failed) return t.skip("an earlier step failed");
    try {
      await run();
    } catch (e) {
      failed = true;
      annotate("extension test failed", `${name}\n${describe(e)}\nDeadBolt: ${await app.text().catch(() => "?")}`);
      throw e;
    }
  });
}

step("it says what is missing, then connects once the user agrees", async () => {
  const login = await page("login");
  let popup = await chrome.popup(login);
  await popup.see("This browser can't reach DeadBolt.");
  await popup.close();

  assert.equal((await app.invoke("enable_browser_extension", { password: PASSWORD })).error, undefined);
  popup = await chrome.popup(login);
  await popup.see("This browser isn't connected to DeadBolt yet.");
  await popup.button("Connect…");
  await app.see("Connect this browser?");
  await answer("Connect");
  await popup.see(`Fill on localhost:${port}`);
  await popup.close();
});

step("it offers the site's logins as plain text, and fills the chosen one", async () => {
  const login = await page("login");
  const popup = await chrome.popup(login);
  await popup.see("someone");
  const text = await popup.text();
  assert.ok(text.includes(HOSTILE) && !text.includes("Elsewhere"), text);
  assert.equal(await popup.run("document.images.length"), 0);
  assert.deepEqual(await values(login), {}, "nothing before the user chooses");

  await popup.button("someone");
  await app.see(`Fill “Example” on localhost:${port}?`);
  await answer("Fill");
  await closed(popup);
  assert.deepEqual(await values(login), { user: "someone", pw: SECRET });
  assert.deepEqual(await login.run("events"), ["input user", "change user", "input pw", "change pw"]);
  assert.ok(!requests.some((r) => r.startsWith("/submitted")), "the form isn't submitted");
});

step("nothing keeps the helper running", async () => {
  // A program that runs can't be updated on Windows.
  if (process.platform === "win32") return;
  const helpers = () => execFileSync("ps", ["-eo", "args"], { encoding: "utf8" }).split(`chrome-extension://${chrome.extension}`).length - 1;
  const popup = await chrome.popup(await page("login"));
  await popup.see("someone");
  assert.equal(helpers(), 1);
  await popup.close();
  await until("the helper to end", async () => helpers() === 0);
});

step("the fill goes on after the popup has closed", async () => {
  const login = await page("login");
  const popup = await chrome.popup(login);
  await popup.button("other");
  await popup.close();
  await app.see(`on localhost:${port}?`);
  await answer("Fill");
  await until("the page to be filled", async () => Object.keys((await values(login)) as object).length > 0);
  assert.deepEqual(await values(login), { user: "other", pw: SECRET });
});

step("only the fields that a user can see and that ask for this login are filled", async () => {
  for (const [name, expected] of Object.entries({
    "first-step": { mail: "someone" },
    "second-step": { pw: SECRET },
    hidden: { user: "someone", pw: SECRET },
    "change-password": { old: SECRET },
    shadow: { user: "someone", pw: SECRET },
    "shadow-fields": { user: "someone", pw: SECRET },
    "shadow-hidden": { user: "someone", pw: SECRET },
    "shadow-slot": { user: "someone", pw: SECRET },
    "shadow-newsletter": { mail: "someone" },
    "shadow-first-step": { login: "someone" },
    "other-button-to-http": { user: "someone", pw: SECRET },
  })) {
    const form = await page(name);
    const popup = await chrome.popup(form);
    await popup.button("someone");
    await closed(popup);
    assert.deepEqual(await values(form), expected, name);
  }
});

step("other pages are refused", async () => {
  for (const [name, reason] of Object.entries({
    frame: "There is no login form on this page",
    search: "There is no login form on this page",
    "to-http": "without encryption",
    "shadow-to-http": "without encryption",
    "shadow-named-to-http": "without encryption",
    "shadow-slot-to-http": "without encryption",
    "button-to-http": "without encryption",
    "image-to-http": "without encryption",
    "outer-button-to-http": "without encryption",
    "shadow-button-to-http": "without encryption",
    sandboxed: "keeps in a sandbox",
  })) {
    const form = await page(name);
    const popup = await chrome.popup(form);
    await popup.see(reason);
    await popup.close();
    assert.deepEqual(await values(form), {}, name);
  }
  // A sign-up form gets the username at most, never the password.
  for (const name of ["sign-up", "shadow-sign-up"]) {
    const popup = await chrome.popup(await page(name));
    await popup.see("There is no login form on this page");
    await popup.close();
  }
  const other = await page("login", "127.0.0.1");
  const none = await chrome.popup(other);
  await none.see(`No login for 127.0.0.1:${port}`);
  await none.close();
  const internal = await chrome.open("chrome://version/");
  const refused = await chrome.popup(internal);
  await refused.see("can't fill logins on this page");
  await refused.close();
});

step("a page that changed while DeadBolt asked gets nothing", async () => {
  for (const [to, now] of [
    // Chrome itself would allow the first one.
    ["/login?elsewhere", "?elsewhere"],
    [`http://127.0.0.1:${port}/login?other-site`, "?other-site"],
  ]) {
    // Disconnecting makes DeadBolt ask again for each login.
    const { ok } = (await app.invoke("browser_status")) as { ok: { browsers: { id: string }[] } };
    await app.invoke("disconnect_browser", { id: ok.browsers[0].id });
    const login = await page("login");
    let popup = await chrome.popup(login);
    await popup.button("Connect…");
    await answer("Connect");
    await popup.button("someone");
    await app.see("Fill “Example”");
    await login.run(`location.href = ${JSON.stringify(to)}`);
    await until("the other page", async () => (await login.run("location.search + document.readyState")) === `${now}complete`);
    if (now === "?elsewhere") {
      await answer("Fill");
      await popup.see("The page changed in the meantime.");
      await popup.close();
    } else {
      // Without a popup to say it, the button does.
      await popup.close();
      await answer("Fill");
      await until("the mark on the button", async () => (await chrome.mark()).text === "!");
      assert.match((await chrome.mark()).title, /The page changed in the meantime/);
      popup = await chrome.popup(login);
      await until("the mark to go", async () => (await chrome.mark()).text === "");
      await popup.close();
    }
    assert.deepEqual(await values(login), {}, to);
  }
});

step("while DeadBolt is locked or turned off, nothing is offered", async () => {
  const login = await page("login");
  await app.button("Lock");
  let popup = await chrome.popup(login);
  await popup.see("DeadBolt is locked.");
  assert.ok(!(await popup.text()).includes("someone"));
  await popup.button("Open DeadBolt");
  await popup.see("Continue in DeadBolt");
  await popup.close();
  await app.invoke("disable_browser_extension");
  popup = await chrome.popup(login);
  await popup.see("This browser can't reach DeadBolt.");
  await popup.close();
  assert.deepEqual(await values(login), {});
});
