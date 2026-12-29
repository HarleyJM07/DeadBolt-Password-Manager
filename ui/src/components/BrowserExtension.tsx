import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "../api";
import { BROWSER_EVENT, type BrowserStatus } from "../types";
import ConfirmPassword from "./ConfirmPassword";
import { ConfirmButton, GroupRow } from "./a11y";

/** Turns the browser extension on, and lists the connected browsers. */
export default function BrowserExtension({ onError }: { onError: (e: unknown) => void }) {
  const [status, setStatus] = useState<BrowserStatus | null>(null);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api.browserStatus().then(setStatus).catch(onError);
  }, [onError]);
  useEffect(() => {
    refresh();
    const unlisten = listen(BROWSER_EVENT, refresh);
    return () => {
      void unlisten.then((f) => f());
    };
  }, [refresh]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
      refresh();
    }
  };

  if (!status) return null;
  return (
    <GroupRow label="Browser extension">
      <label className="checkbox">
        <input
          type="checkbox"
          aria-describedby="browser-hint"
          checked={status.enabled || asking}
          disabled={busy}
          onChange={() => (status.enabled ? void run(api.disableBrowserExtension) : setAsking(!asking))}
        />{" "}
        Fill logins in Chrome and Chromium
      </label>
      {asking && (
        <ConfirmPassword
          submitLabel="Turn on"
          onSubmit={async (password) => {
            await api.enableBrowserExtension(password);
            setAsking(false);
            refresh();
          }}
          onCancel={() => setAsking(false)}
        />
      )}
      <p className="hint muted" id="browser-hint">
        Needs the DeadBolt extension from the Chrome Web Store in your browser. It can only ask for logins of the site you are on, and
        DeadBolt asks you the first time each one is used after it starts. Turning this off disconnects all
        browsers.
      </p>
      {status.enabled &&
        (status.browsers.length === 0 ? (
          <p className="hint">No browser is connected yet. Click the extension's button in your browser.</p>
        ) : (
          <ul className="browsers" aria-label="Connected browsers">
            {status.browsers.map((b) => (
              <li key={b.id} className="row">
                <span>
                  {b.name} <span className="muted small">since {new Date(b.connectedAt * 1000).toLocaleDateString()}</span>
                </span>
                <ConfirmButton
                  label="Disconnect…"
                  question="It can't fill logins until you connect it again."
                  confirmLabel="Disconnect"
                  className="link"
                  disabled={busy}
                  onConfirm={() => void run(() => api.disconnectBrowser(b.id))}
                />
              </li>
            ))}
          </ul>
        ))}
    </GroupRow>
  );
}
