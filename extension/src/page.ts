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

  // Not `element.children`, which is the field of that name if a form has one.
  const childrenOf = Object.getOwnPropertyDescriptor(Element.prototype, "children")!.get!;

  // Each field with its form, in the order that the user sees: with what is in
  // shadow roots, closed ones too, and what is slotted into them in its slot.
  // The browser's own, such as those of a video player, aren't returned.
  const forms = new Map<HTMLInputElement, HTMLFormElement | null>();
  // Buttons that send their form to an address of their own.
  const senders: { form: HTMLFormElement | null; to: string }[] = [];
  const search = (element: Element, around: HTMLFormElement | null) => {
    const inner = element instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(element) : null;
    if (element instanceof HTMLFormElement) {
      around = element;
    } else if (inner) {
      // Like a field, a component can name a form that it isn't inside of.
      const named = (element.getRootNode() as Document | ShadowRoot).getElementById(element.getAttribute("form") ?? "");
      if (named instanceof HTMLFormElement) around = named;
    }
    if (element instanceof HTMLInputElement) forms.set(element, element.form ?? around);
    if (element instanceof HTMLInputElement || element instanceof HTMLButtonElement) {
      const sends = ["submit", "image"].includes(element.type) && element.hasAttribute("formaction");
      if (sends) senders.push({ form: element.form ?? around, to: element.formAction });
    }
    const slotted = element instanceof HTMLSlotElement ? element.assignedElements() : [];
    const children: Iterable<Element> = inner ? inner.children : slotted.length ? slotted : childrenOf.call(element);
    for (const child of children) search(child, around);
  };
  search(document.documentElement, null);
  const inputs = [...forms.keys()].filter(usable);

  // With several password fields, it is a form to sign up or to change the
  // password. Then only one that says it is for the current password counts.
  const passwords = inputs.filter((i) => i.type === "password" && !hints(i).includes("new-password"));
  const password =
    passwords.find((i) => hints(i).includes("current-password")) ?? (passwords.length === 1 ? passwords[0] : undefined);

  const texts = inputs.filter((i) => ["text", "email", "tel"].includes(i.type));
  const named = (i: HTMLInputElement) => hints(i).includes("username");
  let username: HTMLInputElement | undefined;
  if (password) {
    const form = forms.get(password);
    const before = texts.filter((i) => inputs.indexOf(i) < inputs.indexOf(password) && forms.get(i) === form);
    username = before.find(named) ?? before.at(-1);
  } else if (passwords.length === 0) {
    // Sites that ask for the username first. A field has to look like one,
    // since the page could just as well have a search box.
    const looks = (i: HTMLInputElement) =>
      hints(i).includes("email") || i.type === "email" || /user|login|e-?mail/i.test(`${i.name} ${i.id}`);
    // Several can, such as one for a newsletter. Then a name that is about
    // logging in counts most, and components of the page count least.
    const likely = texts.filter(looks);
    username =
      texts.find(named) ??
      likely.find((i) => /user|login/i.test(`${i.name} ${i.id}`)) ??
      likely.find((i) => i.getRootNode() === document) ??
      likely[0];
  }

  const field = password ?? username;
  const form = field && forms.get(field);
  // Not `form.action`, which is the field of that name if the form has one.
  const action = form && Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")!.get!.call(form);
  const targets = [action, ...senders.filter((s) => form && s.form === form).map((s) => s.to)];
  const insecure = targets.some((address) => {
    const target = address ? URL.parse(address) : null;
    return target?.protocol === "http:" && target.origin !== location.origin;
  });

  // Not `location.origin`: a sandboxed page has the address of its site, but the
  // browser keeps it apart, since the site doesn't trust it. This is "null" then.
  const { origin } = globalThis;
  const report = { origin, username: !!username, password: !!password, insecure, visit: world.deadboltVisit ?? "" };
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
