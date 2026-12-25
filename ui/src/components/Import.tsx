import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { api, errorMessage } from "../api";
import { focusOnMount, useReturnFocus } from "./a11y";
import type { ImportSummary, SkipReason } from "../types";

const REASON: Record<SkipReason, string> = {
  secureNote: "secure note (not supported yet)",
  sshKey: "SSH key (not supported)",
  deleted: "in Bitwarden's trash",
  unknownType: "unknown item type",
};

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/**
 * Import from a Bitwarden export: choose the file, check the preview, then
 * confirm. The file is read and parsed in Rust; the UI only sees counts
 * and the names of skipped items.
 */
export default function ImportFromBitwarden({ onImported }: { onImported: () => void }) {
  const [path, setPath] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportSummary | null>(null);
  const [done, setDone] = useState<{ count: number; path: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const button = useReturnFocus(preview !== null);

  const choose = async () => {
    setError(null);
    setDone(null);
    const picked = await open({
      multiple: false,
      directory: false,
      filters: [{ name: "Bitwarden export", extensions: ["json", "csv"] }],
    });
    if (typeof picked !== "string") return;
    setBusy(true);
    try {
      setPreview(await api.importPreview(picked));
      setPath(picked);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const cancel = () => {
    void api.importCancel();
    setPreview(null);
    setPath(null);
  };

  const commit = async () => {
    setBusy(true);
    try {
      const count = await api.importCommit();
      setDone({ count, path: path ?? "" });
      setPreview(null);
      setPath(null);
      onImported();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  if (preview) {
    const total = preview.logins + preview.cards + preview.identities;
    const n = preview.notes;
    return (
      <div className="import-preview">
        <p ref={focusOnMount} tabIndex={-1}>
          <strong>{preview.source}</strong>: {path}
        </p>
        <ul id="import-counts">
          <li>{plural(preview.logins, "login")}</li>
          <li>{plural(preview.cards, "card")}</li>
          <li>{plural(preview.identities, "identity").replace("identitys", "identities")}</li>
          <li>{plural(preview.newFolders, "new folder")}</li>
        </ul>
        {preview.skipped.length > 0 && (
          <details>
            <summary>{plural(preview.skipped.length, "item")} won't be imported</summary>
            <ul className="skipped">
              {preview.skipped.map((s, i) => (
                <li key={i}>
                  {s.name || "(untitled)"} — {REASON[s.reason]}
                </li>
              ))}
            </ul>
          </details>
        )}
        <ul className="hint muted">
          {n.totpAsCustomField > 0 && (
            <li>{plural(n.totpAsCustomField, "TOTP secret")} will be kept as a hidden custom field named “TOTP”.</li>
          )}
          {n.passkeysDropped > 0 && <li>{plural(n.passkeysDropped, "item")} with a passkey: passkeys can't be imported.</li>}
          {n.passwordHistoryDropped > 0 && (
            <li>Password history ({plural(n.passwordHistoryDropped, "item")}) isn't imported.</li>
          )}
          {n.linkedFieldsDropped > 0 && <li>{plural(n.linkedFieldsDropped, "linked field")} can't be imported.</li>}
          <li>Importing the same file twice creates duplicates.</li>
        </ul>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="row">
          <button type="button" className="primary" onClick={commit} disabled={busy || total === 0}>
            {busy ? "Importing…" : `Import ${plural(total, "item")}`}
          </button>
          <button type="button" className="link" onClick={cancel} disabled={busy}>
            Cancel
          </button>
        </div>
      </div>
    );
  }

  return (
    <div>
      <button type="button" ref={button} onClick={choose} disabled={busy}>
        {busy ? "Reading…" : "Import from Bitwarden…"}
      </button>
      <p className="hint muted">An unencrypted Bitwarden export (.json or .csv). Nothing is added until you confirm.</p>
      {error && <p className="error" role="alert">{error}</p>}
      {done && (
        <div className="notice" id="import-done" role="alert">
          <p>Imported {plural(done.count, "item")}.</p>
          <p>
            <strong>Delete the export file now.</strong> It holds all your passwords unencrypted: {done.path}. Empty
            your trash or recycle bin afterwards too.
          </p>
        </div>
      )}
    </div>
  );
}
