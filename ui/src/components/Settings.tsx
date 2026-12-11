import { useCallback, useEffect, useState } from "react";
import { api, isApiError } from "../api";
import { KEYSTORE_NAME, type QuickUnlockStatus, type Settings as SettingsData } from "../types";

const AUTO_LOCK = [0, 1, 2, 5, 10, 15, 30, 60];
const CLIPBOARD = [0, 10, 20, 30, 45, 60, 90, 120, 300];
const QUICK_UNLOCK_DAYS = [1, 3, 7, 14, 30, 60, 90];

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

export default function Settings({ onError }: { onError: (e: unknown) => void }) {
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [saved, setSaved] = useState(false);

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

      <QuickUnlock
        days={settings.quickUnlockDays}
        onDays={(quickUnlockDays) => update({ quickUnlockDays })}
        onError={onError}
      />
    </div>
  );
}
