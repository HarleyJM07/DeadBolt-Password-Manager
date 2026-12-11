import { useEffect, useState, type FormEvent } from "react";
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
      onUnlocked();
    } catch (err) {
      setError(isApiError(err) && err.kind === "wrongPassword" ? "Wrong password." : errorMessage(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center-screen">
      <form className="card unlock" onSubmit={submit}>
        <h1>Vault locked</h1>
        <p className="muted path">{vaultPath}</p>
        <label htmlFor="pw">Master password</label>
        <input
          id="pw"
          type="password"
          autoFocus
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && <p className="error">{error}</p>}
        {quick?.ready && quick.available && (
          <button type="button" className="quick-unlock" onClick={quickUnlock} disabled={busy}>
            Unlock with {KEYSTORE_NAME[quick.available]}
          </button>
        )}
        <div className="row end">
          <button type="button" className="link" onClick={onOpenOther}>
            Open a different vault
          </button>
          <button type="submit" className="primary" disabled={!password || busy}>
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        </div>
      </form>
    </div>
  );
}
