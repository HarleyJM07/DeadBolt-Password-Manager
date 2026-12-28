import { useState, type FormEvent } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { api } from "../api";
import { ConfirmButton, invalid, useReturnFocus } from "./a11y";
import { wrongMasterPassword } from "./ConfirmPassword";
import { PasswordStrength, useNewPassword } from "./strength";

/**
 * Encrypted backup export (SPEC.md §8): a separate .vault file protected by
 * its own password, which "Open an existing vault" can open.
 */
export default function ExportBackup() {
  const [open, setOpen] = useState(false);
  const [master, setMaster] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const button = useReturnFocus(open);

  const fresh = useNewPassword(password);
  const mismatch = confirm.length > 0 && password !== confirm;
  const canSubmit = master !== "" && fresh.ok && password === confirm && !busy;

  const close = () => {
    setOpen(false);
    setMaster("");
    setPassword("");
    setConfirm("");
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setError(null);
    const today = new Date().toISOString().slice(0, 10);
    const picked = await save({
      defaultPath: `passwords-backup-${today}.vault`,
      filters: [{ name: "Vault", extensions: ["vault"] }],
    });
    if (typeof picked !== "string") return;
    const path = picked.endsWith(".vault") ? picked : `${picked}.vault`;
    setBusy(true);
    try {
      await api.exportBackup(path, master, password, fresh.accepted);
      close();
      setDone(path);
    } catch (err) {
      setError(wrongMasterPassword(err));
    } finally {
      setBusy(false);
    }
  };

  if (!open) {
    return (
      <div>
        <button type="button" ref={button} onClick={() => (setOpen(true), setDone(null))}>
          Export encrypted backup…
        </button>
        <p className="hint muted">A copy of the vault in a separate file, protected by a password you choose.</p>
        {done && (
          <div className="notice ok" id="export-done" role="alert">
            <p>Backup saved and checked: {done}</p>
            <p>
              To restore it, use “Open an existing vault” with the backup's password. Your recovery key doesn't open
              backups, so keep that password safe.
            </p>
          </div>
        )}
      </div>
    );
  }

  return (
    <form className="change-password" onSubmit={submit}>
      <label htmlFor="backup-master">Your master password</label>
      <input
        id="backup-master"
        type="password"
        autoComplete="current-password"
        autoFocus
        value={master}
        onChange={(e) => setMaster(e.target.value)}
      />
      <label htmlFor="backup-pw">Backup password</label>
      <input
        id="backup-pw"
        type="password"
        autoComplete="new-password"
        {...invalid(fresh.tooShort, "backup-pw-error")}
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <PasswordStrength value={fresh} errorId="backup-pw-error" />
      <label htmlFor="backup-confirm">Confirm backup password</label>
      <input
        id="backup-confirm"
        type="password"
        autoComplete="new-password"
        {...invalid(mismatch, "backup-confirm-error")}
        value={confirm}
        onChange={(e) => setConfirm(e.target.value)}
      />
      {mismatch && <p className="hint error" id="backup-confirm-error">The passwords don't match.</p>}
      <p className="hint muted">
        Anyone with the file and this password can open the backup. The recovery key doesn't work for it.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row end">
        <button type="button" className="link" onClick={close}>
          Cancel
        </button>
        <button type="submit" className="primary" disabled={!canSubmit}>
          {busy ? "Exporting…" : "Choose location and export…"}
        </button>
      </div>
    </form>
  );
}

/** The rolling backups DeadBolt keeps by itself (SPEC.md §8). */
export function EarlierVersions({ onError }: { onError: (e: unknown) => void }) {
  const [deleted, setDeleted] = useState<number | null>(null);
  const remove = () => api.deleteBackups().then(setDeleted).catch(onError);
  return (
    <div>
      <ConfirmButton
        label="Delete earlier versions…"
        question="Delete all automatic copies of earlier versions?"
        confirmLabel="Delete copies"
        onConfirm={remove}
      />
      <p className="hint muted">
        DeadBolt keeps the last versions of your vault in the “backups” folder next to it. They still open with
        the password and recovery key they were saved with, so delete them if someone else may know those.
      </p>
      <span className="muted small" role="status">
        {deleted !== null && `Deleted ${deleted} earlier version${deleted === 1 ? "" : "s"}`}
      </span>
    </div>
  );
}
