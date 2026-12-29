import { useCallback, useEffect, useId, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "../api";
import { BROWSER_EVENT, type OpenQuestion } from "../types";

/** The window can appear while the user is clicking or typing elsewhere. */
export const ALLOW_DELAY_MS = 800;

/** Asks before a browser gets anything. Rust waits for the answer. */
export default function BrowserQuestion() {
  const [open, setOpen] = useState<OpenQuestion | null>(null);

  const refresh = useCallback(() => {
    // If that fails, the question expires, which counts as a no.
    api.browserQuestion().then(setOpen).catch(() => setOpen(null));
  }, []);
  useEffect(() => {
    const unlisten = listen(BROWSER_EVENT, refresh);
    return () => {
      void unlisten.then((f) => f());
    };
  }, [refresh]);

  if (!open) return null;
  const answer = (allow: boolean) => {
    api.answerBrowserQuestion(open.id, allow).catch(() => {});
    setOpen(null);
  };
  return <Dialog key={open.id} open={open} onAnswer={answer} />;
}

function Dialog({ open: { question }, onAnswer }: { open: OpenQuestion; onAnswer: (allow: boolean) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const deny = useRef<HTMLButtonElement>(null);
  const [ready, setReady] = useState(false);
  const id = useId();

  useEffect(() => {
    dialog.current?.showModal();
    // So that a stray Enter doesn't allow it.
    deny.current?.focus();
    const timer = window.setTimeout(() => setReady(true), ALLOW_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, []);

  const connect = "connect" in question;
  return (
    <dialog
      ref={dialog}
      className="question"
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-text`}
      onCancel={() => onAnswer(false)}
    >
      <h2 id={`${id}-title`}>
        {connect ? "Connect this browser?" : `Fill “${question.fill.title}” on ${question.fill.site}?`}
      </h2>
      <div id={`${id}-text`}>
        {connect ? (
          <p>
            A program that calls itself <strong>{question.connect.browser}</strong> wants to fill logins from
            your vault. Only allow this if you just clicked “Connect” in the DeadBolt extension.
          </p>
        ) : (
          <>
            {question.fill.username && <p>Username: {question.fill.username}</p>}
            <p>
              Only allow this if you just chose this login in your browser. DeadBolt won't ask again for it
              until you restart DeadBolt.
            </p>
          </>
        )}
      </div>
      <div className="row end">
        <button type="button" ref={deny} onClick={() => onAnswer(false)}>
          Don't allow
        </button>
        <button type="button" className="primary" disabled={!ready} onClick={() => onAnswer(true)}>
          {connect ? "Connect" : "Fill"}
        </button>
      </div>
    </dialog>
  );
}
