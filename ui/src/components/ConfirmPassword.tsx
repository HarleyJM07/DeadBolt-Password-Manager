import { useId, useState, type FormEvent, type ReactNode } from "react";
import { errorMessage, isApiError } from "../api";

export const wrongMasterPassword = (err: unknown) =>
  isApiError(err) && err.kind === "wrongPassword" ? "Your master password is wrong." : errorMessage(err);

/**
 * Asks for the master password before something that gives or takes away
 * lasting access, so that an unlocked screen isn't enough. Rust checks it.
 */
export default function ConfirmPassword({
  submitLabel,
  busyLabel = "Checking…",
  cancelLabel = "Cancel",
  onSubmit,
  onCancel,
  children,
}: {
  submitLabel: string;
  busyLabel?: string;
  cancelLabel?: string;
  /** Does it with this password. Errors are shown here. */
  onSubmit: (password: string) => Promise<void>;
  onCancel: () => void;
  children?: ReactNode;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(password);
    } catch (err) {
      setError(wrongMasterPassword(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="change-password" onSubmit={submit}>
      {children}
      <label htmlFor={id}>Master password</label>
      <input
        id={id}
        type="password"
        autoComplete="current-password"
        autoFocus
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row end">
        <button type="button" className="link" disabled={busy} onClick={onCancel}>
          {cancelLabel}
        </button>
        <button type="submit" className="primary" disabled={!password || busy}>
          {busy ? busyLabel : submitLabel}
        </button>
      </div>
    </form>
  );
}
