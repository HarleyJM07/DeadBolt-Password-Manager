// The one function that runs in a web page, in the extension's isolated
// world: the page's scripts can't reach it, but share the document with it.

export interface Values {
  username: string | null;
  password: string | null;
}

export interface PageReport {
  /** Only the origin: DeadBolt doesn't need to know more. */
  origin: string;
  /** Whether there is a field for it. */
  username: boolean;
  password: boolean;
  /** The form would send what is filled in without encryption. */
  insecure: boolean;
  /** Names this very document: the next one, even of the same site, has another. */
  visit: string;
}

/**
 * Finds the login fields and, given `values`, fills them, but only in the
 * document that already had the name `visit`. Never submits.
 *
 * Chrome's `documentIds` isn't enough for that: after a move to another page
 * of the same site, Chrome 159 took the old page's ID and ran this in the new
 * page. Global variables of the isolated world are gone with the document.
 *
 * Chrome sends its source text to the page, so it can't use anything from
 * outside itself.
 */
export function onPage(values: Values | null, visit: string): PageReport {
  const world = globalThis as { deadboltVisit?: string };
  if (!values) world.deadboltVisit ??= visit;
  const same = world.deadboltVisit === visit;

  const usable = (input: HTMLInputElement) => {
    // What the user can't see isn't filled: a page could collect it unnoticed.
    const box = input.getBoundingClientRect();
    return (
      !input.disabled &&
      !input.readOnly &&
      input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) &&
      box.width > 4 &&
      box.height > 4 &&
      box.right + scrollX > 0 &&
      box.bottom + scrollY > 0
    );
  };
  const hints = (input: HTMLInputElement) => input.autocomplete.toLowerCase().split(/\s+/);

  // In the order of the page, with what is in shadow roots, closed ones too.
  // The browser's own, such as those of a video player, aren't returned.
  const all: HTMLInputElement[] = [];
  const search = (root: Document | ShadowRoot) => {
    for (const element of root.querySelectorAll("*")) {
      if (element instanceof HTMLInputElement) all.push(element);
      const inner = element instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(element) : null;
      if (inner) search(inner);
    }
  };
  search(document);
  const inputs = all.filter(usable);

  /** Its form, which can be outside the shadow root that it is in. */
  const formOf = (input: HTMLInputElement) => {
    let { form } = input;
    for (let root = input.getRootNode(); !form && root instanceof ShadowRoot; root = root.host.getRootNode()) {
      form = root.host.closest("form");
    }
    return form;
  };

  // With several password fields, it is a form to sign up or to change the
  // password. Then only one that says it is for the current password counts.
  const passwords = inputs.filter((i) => i.type === "password" && !hints(i).includes("new-password"));
  const password =
    passwords.find((i) => hints(i).includes("current-password")) ?? (passwords.length === 1 ? passwords[0] : undefined);

  const texts = inputs.filter((i) => ["text", "email", "tel"].includes(i.type));
  const named = (i: HTMLInputElement) => hints(i).includes("username");
  let username: HTMLInputElement | undefined;
  if (password) {
    const form = formOf(password);
    const before = texts.filter((i) => inputs.indexOf(i) < inputs.indexOf(password) && formOf(i) === form);
    username = before.find(named) ?? before.at(-1);
  } else if (passwords.length === 0) {
    // Sites that ask for the username first. A field has to look like one,
    // since the page could just as well have a search box.
    const looks = (i: HTMLInputElement) =>
      hints(i).includes("email") || i.type === "email" || /user|login|e-?mail/i.test(`${i.name} ${i.id}`);
    username = texts.find(named) ?? texts.find(looks);
  }

  const field = password ?? username;
  const form = field && formOf(field);
  // Not `form.action`, which is the field of that name if the form has one.
  const action = form && Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")!.get!.call(form);
  const target = action ? URL.parse(action) : null;
  const insecure = target?.protocol === "http:" && target.origin !== location.origin;

  const report = { origin: location.origin, username: !!username, password: !!password, insecure, visit: world.deadboltVisit ?? "" };
  if (!values || !same || insecure) return report;

  const fill = (input: HTMLInputElement | undefined, value: string | null) => {
    if (!input || value === null) return;
    input.focus();
    input.value = value;
    // So that the page notices, as if it had been typed.
    input.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText" }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };
  fill(username, values.username);
  fill(password, values.password);
  return report;
}
