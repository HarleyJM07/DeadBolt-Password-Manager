import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, errorMessage } from "../api";
import { UPDATE_EVENT, type UpdateInfo, type UpdateStatus } from "../types";

const RELEASES_URL = "https://github.com/HarleyJM07/DeadBolt-Password-Manager/releases/latest";

/** The update found by the startup check or a manual one, kept current. */
export function useAvailableUpdate(): UpdateInfo | null {
  const [available, setAvailable] = useState<UpdateInfo | null>(null);
  useEffect(() => {
    api
      .updateStatus()
      .then((s) => setAvailable(s.available))
      .catch(() => {});
    const unlisten = listen<UpdateInfo>(UPDATE_EVENT, (e) => setAvailable(e.payload));
    return () => void unlisten.then((f) => f());
  }, []);
  return available;
}

function lastChecked(seconds: number): string {
  if (seconds === 0) return "Never checked.";
  return `Last checked ${new Date(seconds * 1000).toLocaleString()}.`;
}

/** The Settings row: the automatic-check toggle, "Check now" and install. */
export default function Updates({
  enabled,
  onToggle,
}: {
  enabled: boolean;
  onToggle: (on: boolean) => void;
}) {
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  const [busy, setBusy] = useState<"checking" | "installing" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => api.updateStatus().then(setStatus).catch((e) => setError(errorMessage(e)));
  useEffect(() => void refresh(), []);

  const checkNow = async () => {
    setBusy("checking");
    setError(null);
    setMessage(null);
    try {
      const found = await api.checkForUpdates();
      if (!found) setMessage("DeadBolt is up to date.");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
      await refresh();
    }
  };

  const install = async () => {
    setBusy("installing");
    setError(null);
    try {
      // Restarts the app on success.
      await api.installUpdate();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(null);
    }
  };

  if (!status) return null;
  const update = status.available;
  return (
    <div>
      <label className="checkbox">
        <input type="checkbox" checked={enabled} onChange={(e) => onToggle(e.target.checked)} /> Check for updates
        automatically
      </label>
      <p className="hint muted">
        At most once a day, when DeadBolt starts. This is the only time DeadBolt connects to the internet: it asks
        GitHub for the latest version and sends nothing about you or your vault, though GitHub sees your IP address.
        You're on version {status.currentVersion}. {lastChecked(status.lastCheck)}
      </p>
      {!update && (
        <button type="button" onClick={checkNow} disabled={busy !== null}>
          {busy === "checking" ? "Checking…" : "Check now"}
        </button>
      )}
      <div role="status">{message && <p className="hint">{message}</p>}</div>
      {update && (
        <div className="notice ok" id="update-available">
          <p>
            <strong>DeadBolt {update.version} is available.</strong>
          </p>
          {update.notes && <p className="release-notes">{update.notes}</p>}
          {status.installMode === "inApp" ? (
            <>
              <p className="hint muted">The vault locks and DeadBolt restarts to finish the update.</p>
              <button type="button" className="primary" onClick={install} disabled={busy !== null}>
                {busy === "installing" ? "Downloading and installing…" : "Install and restart"}
              </button>
            </>
          ) : (
            <p className="hint">
              Update it the way you installed it: with your package manager, or download it from{" "}
              <code className="selectable">{RELEASES_URL}</code>.
            </p>
          )}
        </div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  );
}
