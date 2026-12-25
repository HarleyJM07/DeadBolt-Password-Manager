import { useState, type FormEvent } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { api, errorMessage, isApiError } from "../api";
import { focusOnMount, invalid } from "./a11y";

const FILTERS = [{ name: "Vault", extensions: ["vault"] }];
const MIN_PASSWORD_LENGTH = 8;

/** First run, or "Open a different vault": create a new vault or open one. */
export default function Setup({
  onDone,
  onCancel,
}: {
  /** `created` is true for a brand-new vault. */
  onDone: (created: boolean) => void;
  onCancel?: () => void;
}) {
  const [mode, setMode] = useState<"create" | "open">("create");
  const [path, setPath] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const switchMode = (m: "create" | "open") => {
    setMode(m);
    setPath(null);
    setPassword("");
    setConfirm("");
    setError(null);
  };

  const choose = async () => {
    const picked =
      mode === "create"
        ? await save({ defaultPath: "passwords.vault", filters: FILTERS })
        : await open({ multiple: false, directory: false, filters: FILTERS });
    if (typeof picked === "string") {
      setPath(mode === "create" && !picked.endsWith(".vault") ? `${picked}.vault` : picked);
    }
  };

  const tooShort = mode === "create" && password.length < MIN_PASSWORD_LENGTH;
  const mismatch = mode === "create" && password !== confirm;
  const canSubmit = !!path && password.length > 0 && !tooShort && !mismatch && !busy;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit || !path) return;
    setBusy(true);
    setError(null);
    try {
      if (mode === "create") await api.createVault(path, password);
      else await api.openVault(path, password);
      setPassword("");
      setConfirm("");
      onDone(mode === "create");
    } catch (err) {
      setError(isApiError(err) && err.kind === "wrongPassword" ? "Wrong password." : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="center-screen">
      <form className="card setup" onSubmit={submit}>
        <h1 ref={focusOnMount} tabIndex={-1}>
          DeadBolt
        </h1>
        <div className="tabs">
          <button type="button" aria-pressed={mode === "create"} className={mode === "create" ? "active" : ""} onClick={() => switchMode("create")}>
            Create a new vault
          </button>
          <button type="button" aria-pressed={mode === "open"} className={mode === "open" ? "active" : ""} onClick={() => switchMode("open")}>
            Open an existing vault
          </button>
        </div>

        <label htmlFor="vault-file">Vault file</label>
        <div className="row">
          <input id="vault-file" readOnly value={path ?? ""} placeholder="No file chosen" />
          <button type="button" onClick={choose}>
            {mode === "create" ? "Choose location…" : "Choose file…"}
          </button>
        </div>

        <label htmlFor="pw">{mode === "create" ? "Master password" : "Password"}</label>
        <input
          id="pw"
          type="password"
          autoComplete={mode === "create" ? "new-password" : "current-password"}
          {...invalid(password !== "" && tooShort, "pw-error")}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {mode === "create" && (
          <>
            <label htmlFor="confirm">Confirm master password</label>
            <input
              id="confirm"
              type="password"
              autoComplete="new-password"
              {...invalid(confirm !== "" && mismatch, "confirm-error")}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
            />
            {password && tooShort && <p className="hint error" id="pw-error">Use at least {MIN_PASSWORD_LENGTH} characters.</p>}
            {confirm && mismatch && <p className="hint error" id="confirm-error">The passwords don't match.</p>}
            <p className="hint">
              If you forget this password, the vault can't be recovered. Nobody, including the
              makers of this app, can reset it.
            </p>
          </>
        )}

        {error && <p className="error" role="alert">{error}</p>}
        <div className="row end">
          {onCancel && (
            <button type="button" onClick={onCancel}>
              Cancel
            </button>
          )}
          <button type="submit" className="primary" disabled={!canSubmit}>
            {busy ? (mode === "create" ? "Creating…" : "Opening…") : mode === "create" ? "Create vault" : "Open vault"}
          </button>
        </div>
      </form>
    </main>
  );
}
