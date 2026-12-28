import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "../api";
import { focusOnMount, invalid } from "./a11y";
import { PasswordStrength, useNewPassword } from "./strength";

/**
 * Shows a freshly created recovery key once. It can't be shown again, so
 * the user must confirm they saved it before moving on.
 */
export function RecoveryKeyView({ recoveryKey, onDone }: { recoveryKey: string; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  return (
    <div className="recovery">
      <div className="recovery-sheet">
        <h2 ref={focusOnMount} tabIndex={-1}>
          Recovery key
        </h2>
        <p>
          This key opens your vault if you forget your master password. Keep it somewhere safe and
          offline, apart from your computer. Anyone who has it and your vault file can open the vault.
        </p>
        <p className="recovery-key" id="recovery-key-text">
          {recoveryKey}
        </p>
        <p className="muted small print-only">Created {new Date().toLocaleDateString()}</p>
      </div>
      <p className="hint muted">This is the only time it is shown. A new key replaces the old one.</p>
      <label className="checkbox">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        I've written down or printed my recovery key
      </label>
      <div className="row end">
        <button type="button" onClick={() => window.print()}>
          Print…
        </button>
        <button type="button" className="primary" disabled={!saved} onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  );
}

/** Right after creating a vault (SPEC.md §9): offer a recovery key. */
export function RecoveryOffer({ onDone }: { onDone: () => void }) {
  const [key, setKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const create = async () => {
    try {
      setKey(await api.createRecoveryKey());
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <main className="center-screen">
      <div className="card wide">
        {key ? (
          <RecoveryKeyView recoveryKey={key} onDone={onDone} />
        ) : (
          <>
            <h1 ref={focusOnMount} tabIndex={-1}>
              Create a recovery key?
            </h1>
            <p>
              If you forget your master password, a recovery key is the only way back into your vault.
              Without one, a forgotten password means the vault is lost for good.
            </p>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row end">
              <button type="button" className="link" onClick={onDone}>
                Skip for now
              </button>
              <button type="button" className="primary" onClick={create}>
                Create recovery key
              </button>
            </div>
            <p className="hint muted">You can also create one later in Settings.</p>
          </>
        )}
      </div>
    </main>
  );
}

/** Change the master password; `requireCurrent` is false only right after a recovery unlock. */
export function ChangePassword({
  requireCurrent,
  onDone,
  onCancel,
}: {
  requireCurrent: boolean;
  onDone: () => void;
  onCancel?: () => void;
}) {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newKey, setNewKey] = useState<string | null>(null);

  const fresh = useNewPassword(password);
  const mismatch = confirm.length > 0 && password !== confirm;
  const canSubmit =
    (!requireCurrent || current.length > 0) &&
    fresh.ok &&
    password === confirm &&
    !busy;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setError(null);
    try {
      const key = await api.changeMasterPassword(requireCurrent ? current : null, password, fresh.accepted);
      setCurrent("");
      setPassword("");
      setConfirm("");
      if (key) setNewKey(key);
      else onDone();
    } catch (err) {
      setError(
        isApiError(err) && err.kind === "wrongPassword"
          ? "Your current password is wrong."
          : errorMessage(err),
      );
    } finally {
      setBusy(false);
    }
  };

  if (newKey) {
    return (
      <>
        <p>Your master password is changed. Your old recovery key no longer works: save this new one.</p>
        <RecoveryKeyView recoveryKey={newKey} onDone={onDone} />
      </>
    );
  }
  return (
    <form className="change-password" onSubmit={submit}>
      {requireCurrent && (
        <>
          <label htmlFor="current-pw">Current master password</label>
          <input
            id="current-pw"
            type="password"
            autoComplete="current-password"
            autoFocus
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </>
      )}
      <label htmlFor="new-pw">New master password</label>
      <input
        id="new-pw"
        type="password"
        autoComplete="new-password"
        autoFocus={!requireCurrent}
        {...invalid(fresh.tooShort, "new-pw-error")}
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <PasswordStrength value={fresh} errorId="new-pw-error" />
      <label htmlFor="confirm-pw">Confirm new password</label>
      <input
        id="confirm-pw"
        type="password"
        autoComplete="new-password"
        {...invalid(mismatch, "confirm-pw-error")}
        value={confirm}
        onChange={(e) => setConfirm(e.target.value)}
      />
      {mismatch && <p className="hint error" id="confirm-pw-error">The passwords don't match.</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <p className="hint muted">
        Changing the password turns off quick unlock; turn it on again afterwards. If you have a recovery
        key, you get a new one and the old one stops working.
      </p>
      <div className="row end">
        {onCancel && (
          <button type="button" className="link" onClick={onCancel}>
            Cancel
          </button>
        )}
        <button type="submit" className="primary" disabled={!canSubmit}>
          {busy ? "Changing…" : "Change password"}
        </button>
      </div>
    </form>
  );
}

/** After a recovery-key unlock, nothing else is shown until a new password is set. */
export function ForcedNewPassword({ onDone }: { onDone: () => void }) {
  return (
    <main className="center-screen">
      <div className="card">
        <h1>Set a new master password</h1>
        <p>You unlocked with your recovery key. A new master password is needed to continue.</p>
        <ChangePassword requireCurrent={false} onDone={onDone} />
      </div>
    </main>
  );
}
