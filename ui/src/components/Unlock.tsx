import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "../api";
import { KEYSTORE_NAME, type QuickUnlockStatus } from "../types";

export default function Unlock({
  vaultPath,
  onUnlocked,
  onOpenOther,
}: {
  vaultPath: string | null;
  onUnlocked: () => void;
  onOpenOther: () => void;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [quick, setQuick] = useState<QuickUnlockStatus | null>(null);
  const [recovering, setRecovering] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState("");
  // Wrong master passwords in a row; the backend adds a growing wait after 3.
  const [failures, setFailures] = useState(0);
  const passwordBox = useRef<HTMLInputElement>(null);

  const recover = async (e: FormEvent) => {
    e.preventDefault();
    if (!recoveryKey.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.unlockWithRecoveryKey(recoveryKey);
      setRecoveryKey("");
      onUnlocked();
    } catch (err) {
      setError(
        isApiError(err) && err.kind === "wrongRecoveryKey"
          ? "That recovery key doesn't open this vault."
          : errorMessage(err),
      );
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    api.quickUnlockStatus().then(setQuick).catch(() => setQuick(null));
  }, []);

  const quickUnlock = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.quickUnlock();
      onUnlocked();
    } catch (err) {
      if (isApiError(err) && err.kind === "quickUnlockInvalid") {
        setError(
          "Quick unlock stopped working (the master password may have changed), so it has been turned off. Unlock with your password, then turn it on again in Settings.",
        );
      } else if (!(isApiError(err) && err.kind === "cancelled")) {
        setError(errorMessage(err));
      }
      // It may have been turned off (expired, password changed).
      api.quickUnlockStatus().then(setQuick).catch(() => setQuick(null));
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.unlock(password);
      setPassword("");
      setFailures(0);
      onUnlocked();
    } catch (err) {
      const wrong = isApiError(err) && err.kind === "wrongPassword";
      if (wrong) setFailures((n) => n + 1);
      setError(wrong ? "Wrong password." : errorMessage(err));
      setPassword("");
      passwordBox.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  if (recovering) {
    return (
      <main className="center-screen">
        <form className="card unlock" onSubmit={recover}>
          <h1>Unlock with recovery key</h1>
          <p className="muted path">{vaultPath}</p>
          <label htmlFor="recovery-key">Recovery key</label>
          <textarea
            id="recovery-key"
            rows={3}
            autoFocus
            spellCheck={false}
            autoComplete="off"
            placeholder="XXXX-XXXX-XXXX-…"
            value={recoveryKey}
            onChange={(e) => setRecoveryKey(e.target.value)}
          />
          <p className="hint muted">You'll set a new master password next.</p>
          {error && <p className="error" role="alert">{error}</p>}
          <div className="row end">
            <button
              type="button"
              className="link"
              onClick={() => {
                setRecovering(false);
                setRecoveryKey("");
                setError(null);
              }}
            >
              Back
            </button>
            <button type="submit" className="primary" disabled={!recoveryKey.trim() || busy}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
          </div>
        </form>
      </main>
    );
  }

  return (
    <main className="center-screen">
      <form className="card unlock" onSubmit={submit}>
        <h1>Vault locked</h1>
        <p className="muted path">{vaultPath}</p>
        <label htmlFor="pw">Master password</label>
        <input
          id="pw"
          ref={passwordBox}
          type="password"
          autoFocus
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && <p className="error" role="alert">{error}</p>}
        {failures >= 3 && (
          <p className="hint muted">After several wrong tries, each new try waits a little longer.</p>
        )}
        {quick?.ready && quick.available && (
          <button type="button" className="quick-unlock" onClick={quickUnlock} disabled={busy}>
            Unlock with {KEYSTORE_NAME[quick.available]}
          </button>
        )}
        <div className="row end">
          <button
            type="button"
            className="link"
            onClick={() => {
              setRecovering(true);
              setPassword("");
              setError(null);
            }}
          >
            Forgot password?
          </button>
          <button type="button" className="link" onClick={onOpenOther}>
            Open a different vault
          </button>
          <button type="submit" className="primary" disabled={!password || busy}>
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        </div>
      </form>
    </main>
  );
}
