import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "../api";
import {
  KEYSTORE_NAME,
  type QuickUnlockStatus,
  type Settings as SettingsData,
  type UnlockCost as UnlockCostData,
} from "../types";
import { ChangePassword, RecoveryKeyView } from "./Recovery";
import ImportFromBitwarden from "./Import";
import ExportBackup from "./Export";
import Updates from "./Updates";

const AUTO_LOCK = [0, 1, 2, 5, 10, 15, 30, 60];
const CLIPBOARD = [0, 10, 20, 30, 45, 60, 90, 120, 300];
const UNLOCK_SECONDS = [1, 2, 3, 5];
const QUICK_UNLOCK_DAYS = [1, 3, 7, 14, 30, 60, 90];

function MasterPassword({ onChanged }: { onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState(false);
  return (
    <div className="form-row">
      <label>Master password</label>
      <div>
        {open ? (
          <ChangePassword
            requireCurrent
            onDone={() => {
              setOpen(false);
              setDone(true);
              onChanged();
            }}
            onCancel={() => setOpen(false)}
          />
        ) : (
          <div className="row">
            <button type="button" onClick={() => (setOpen(true), setDone(false))}>
              Change…
            </button>
            {done && <span className="muted small">Password changed</span>}
          </div>
        )}
      </div>
    </div>
  );
}

/** How long unlocking takes, which is also what each password guess costs. */
function UnlockTime({ onChanged, onError }: { onChanged: () => void; onError: (e: unknown) => void }) {
  const [cost, setCost] = useState<UnlockCostData | null>(null);
  const [open, setOpen] = useState(false);
  const [seconds, setSeconds] = useState(UNLOCK_SECONDS[0]);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getUnlockCost().then(setCost).catch(onError);
  }, [onError]);

  const close = () => {
    setOpen(false);
    setPassword("");
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await api.setUnlockCost(password, seconds);
      const changed = next.memoryMib !== cost?.memoryMib || next.passes !== cost?.passes;
      setResult(changed ? "Unlock time changed" : "No change needed");
      setCost(next);
      close();
      if (changed) onChanged();
    } catch (err) {
      setError(
        isApiError(err) && err.kind === "wrongPassword" ? "Your master password is wrong." : errorMessage(err),
      );
    } finally {
      setBusy(false);
    }
  };

  if (!cost) return null;
  return (
    <div className="form-row">
      <label>Unlock time</label>
      <div>
        <p className="hint muted" id="unlock-cost">
          Each password guess takes {cost.memoryMib} MiB of memory and {cost.passes} passes. A longer unlock
          time makes a stolen vault file harder to crack.
        </p>
        {open ? (
          <form className="change-password" onSubmit={submit}>
            <label htmlFor="unlock-seconds">Time to unlock on this computer</label>
            <select
              id="unlock-seconds"
              value={seconds}
              disabled={busy}
              onChange={(e) => setSeconds(Number(e.target.value))}
            >
              {UNLOCK_SECONDS.map((s) => (
                <option key={s} value={s}>
                  About {s} second{s === 1 ? "" : "s"}
                </option>
              ))}
            </select>
            <label htmlFor="unlock-cost-pw">Master password</label>
            <input
              id="unlock-cost-pw"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            {error && <p className="error">{error}</p>}
            <p className="hint muted">
              Slower computers will take longer to open this vault. Changing this turns off quick unlock; turn
              it on again afterwards.
            </p>
            <div className="row end">
              <button type="button" className="link" disabled={busy} onClick={close}>
                Cancel
              </button>
              <button type="submit" className="primary" disabled={!password || busy}>
                {busy ? "Measuring…" : "Change unlock time"}
              </button>
            </div>
          </form>
        ) : (
          <div className="row">
            <button type="button" onClick={() => (setOpen(true), setResult(null))}>
              Change…
            </button>
            {result && <span className="muted small">{result}</span>}
          </div>
        )}
      </div>
    </div>
  );
}

function RecoveryKeySetting({ onError }: { onError: (e: unknown) => void }) {
  const [has, setHas] = useState<boolean | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);

  const refresh = useCallback(() => {
    api.hasRecoveryKey().then(setHas).catch(onError);
  }, [onError]);
  useEffect(refresh, [refresh]);

  const create = async () => {
    if (has && !window.confirm("Replace your recovery key? The old one will stop working.")) return;
    try {
      setShown(await api.createRecoveryKey());
    } catch (e) {
      onError(e);
    }
  };
  const remove = async () => {
    try {
      await api.removeRecoveryKey();
      setConfirmRemove(false);
      refresh();
    } catch (e) {
      onError(e);
    }
  };

  if (has === null) return null;
  return (
    <div className="form-row">
      <label>Recovery key</label>
      <div>
        {shown ? (
          <RecoveryKeyView
            recoveryKey={shown}
            onDone={() => {
              setShown(null);
              refresh();
            }}
          />
        ) : (
          <>
            <p className="hint muted" id="recovery-status">
              {has
                ? "Set. It opens the vault if you forget your master password."
                : "Not set. Without one, a forgotten master password means the vault is lost."}
            </p>
            <div className="row">
              <button type="button" onClick={create}>
                {has ? "Replace…" : "Create recovery key"}
              </button>
              {has &&
                (confirmRemove ? (
                  <>
                    <span className="small">Remove it?</span>
                    <button type="button" className="danger" onClick={remove}>
                      Remove
                    </button>
                    <button type="button" className="link" onClick={() => setConfirmRemove(false)}>
                      Keep
                    </button>
                  </>
                ) : (
                  <button type="button" className="link" onClick={() => setConfirmRemove(true)}>
                    Remove
                  </button>
                ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function QuickUnlock({
  days,
  onDays,
  onError,
}: {
  days: number;
  onDays: (days: number) => void;
  onError: (e: unknown) => void;
}) {
  const [status, setStatus] = useState<QuickUnlockStatus | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api.quickUnlockStatus().then(setStatus).catch(onError);
  }, [onError]);
  useEffect(refresh, [refresh]);

  const toggle = async (on: boolean) => {
    setBusy(true);
    try {
      await (on ? api.enableQuickUnlock() : api.disableQuickUnlock());
    } catch (e) {
      if (!(isApiError(e) && e.kind === "cancelled")) onError(e);
    } finally {
      setBusy(false);
      refresh();
    }
  };

  if (!status) return null;
  const kind = status.available;
  return (
    <div className="form-row">
      <label htmlFor="quick-unlock">Quick unlock</label>
      <div>
        {kind === null ? (
          <p className="hint muted">
            Not available on this computer. On Linux it needs a Secret Service such as GNOME Keyring or
            KWallet; on Windows, Windows Hello.
          </p>
        ) : (
          <>
            <label className="checkbox">
              <input
                id="quick-unlock"
                type="checkbox"
                checked={status.enabled}
                disabled={busy}
                onChange={(e) => toggle(e.target.checked)}
              />
              {busy ? `Waiting for ${KEYSTORE_NAME[kind]}…` : `Unlock with ${KEYSTORE_NAME[kind]}`}
            </label>
            <p className="hint muted">
              {kind === "secretService"
                ? "Protected by your login session, not by biometrics: anyone using your unlocked desktop session can unlock the vault this way. "
                : "Asks for your face, fingerprint or PIN. "}
              Your master password is still needed after the app starts.
            </p>
            {status.enabled && (
              <div className="row">
                <label htmlFor="quick-unlock-days" className="muted small">
                  Require the master password every
                </label>
                <select
                  id="quick-unlock-days"
                  value={days}
                  onChange={(e) => onDays(Number(e.target.value))}
                >
                  {QUICK_UNLOCK_DAYS.map((d) => (
                    <option key={d} value={d}>
                      {d} day{d === 1 ? "" : "s"}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default function Settings({
  onError,
  onImported,
}: {
  onError: (e: unknown) => void;
  onImported: () => void;
}) {
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [saved, setSaved] = useState(false);
  // Bumped after a password change, which turns quick unlock off.
  const [quickUnlockKey, setQuickUnlockKey] = useState(0);

  useEffect(() => {
    api.getSettings().then(setSettings).catch(onError);
  }, [onError]);

  const update = async (patch: Partial<SettingsData>) => {
    if (!settings) return;
    try {
      setSettings(await api.updateSettings({ ...settings, ...patch }));
      setSaved(true);
      window.setTimeout(() => setSaved(false), 1500);
    } catch (e) {
      onError(e);
    }
  };

  if (!settings) return null;
  return (
    <div className="editor">
      <header>
        <h2>Settings</h2>
        {saved && <span className="muted small">Saved</span>}
      </header>

      <div className="form-row">
        <label htmlFor="auto-lock">Lock after</label>
        <div>
          <select
            id="auto-lock"
            value={settings.autoLockMinutes}
            onChange={(e) => update({ autoLockMinutes: Number(e.target.value) })}
          >
            {AUTO_LOCK.map((m) => (
              <option key={m} value={m}>
                {m === 0 ? "Never" : `${m} minute${m === 1 ? "" : "s"} of inactivity`}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="form-row">
        <label htmlFor="clipboard">Clear clipboard</label>
        <div>
          <select
            id="clipboard"
            value={settings.clipboardClearSeconds}
            onChange={(e) => update({ clipboardClearSeconds: Number(e.target.value) })}
          >
            {CLIPBOARD.map((s) => (
              <option key={s} value={s}>
                {s === 0 ? "Only when the vault locks" : `${s} seconds after copying`}
              </option>
            ))}
          </select>
          <p className="hint muted">
            Only cleared if it still holds what was copied, so anything you copied since is kept.
          </p>
        </div>
      </div>

      <MasterPassword onChanged={() => setQuickUnlockKey((k) => k + 1)} />
      <UnlockTime onChanged={() => setQuickUnlockKey((k) => k + 1)} onError={onError} />
      <RecoveryKeySetting onError={onError} />
      <QuickUnlock
        key={quickUnlockKey}
        days={settings.quickUnlockDays}
        onDays={(quickUnlockDays) => update({ quickUnlockDays })}
        onError={onError}
      />
      <div className="form-row">
        <label>Import</label>
        <ImportFromBitwarden onImported={onImported} />
      </div>
      <div className="form-row">
        <label>Backup</label>
        <ExportBackup />
      </div>
      <div className="form-row">
        <label>Updates</label>
        <Updates enabled={settings.checkForUpdates} onToggle={(checkForUpdates) => update({ checkForUpdates })} />
      </div>
    </div>
  );
}
