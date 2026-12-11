import { useEffect, useState } from "react";
import { api } from "../api";
import type { Settings as SettingsData } from "../types";

const AUTO_LOCK = [0, 1, 2, 5, 10, 15, 30, 60];
const CLIPBOARD = [0, 10, 20, 30, 45, 60, 90, 120, 300];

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
    </div>
  );
}
