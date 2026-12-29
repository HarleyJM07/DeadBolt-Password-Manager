import { POPUP, type Command, type View } from "./view.ts";

// Titles and usernames can hold anything: they are only ever set as text.
const main = document.querySelector("main")!;
const port = chrome.runtime.connect({ name: POPUP });
const send = (command: Command) => port.postMessage(command);

function element(tag: string, text: string, className = "") {
  const e = document.createElement(tag);
  e.textContent = text;
  e.className = className;
  return e;
}

function button(onClick: () => void, ...content: (string | Node)[]) {
  const b = document.createElement("button");
  b.append(...content);
  b.addEventListener("click", () => {
    for (const other of document.querySelectorAll("button")) other.disabled = true;
    onClick();
  });
  return b;
}

const ACTIONS = {
  connect: ["Connect…", { connect: {} }],
  show: ["Open DeadBolt", { show: {} }],
} as const;

function draw(view: View) {
  if (view.kind === "filled") return window.close();
  if (view.kind === "message") {
    main.replaceChildren(element("p", view.text));
    if (view.action) {
      const [label, command] = ACTIONS[view.action];
      main.append(button(() => send(command), label));
    }
  } else {
    const list = document.createElement("ul");
    for (const { id, title, username } of view.logins) {
      const item = document.createElement("li");
      const lines = [element("span", title, "title"), element("span", username, "username")];
      item.append(button(() => send({ fill: { login: id } }), ...lines));
      list.append(item);
    }
    main.replaceChildren(element("h1", `Fill on ${view.site}`), list);
    if (view.more) main.append(element("p", "There are more logins for this site than fit here."));
  }
  document.querySelector("button")?.focus();
}

port.onMessage.addListener(draw);
port.onDisconnect.addListener(() => {
  draw({ kind: "message", text: "Something went wrong. Close this and try again." });
});

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
if (tab?.id !== undefined) send({ start: { tabId: tab.id } });
