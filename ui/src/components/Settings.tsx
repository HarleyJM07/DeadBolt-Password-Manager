import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, isApiError } from "../api";
import {
  KEYSTORE_NAME,
  type QuickUnlockStatus,
  type Settings as SettingsData,
  type UnlockCost as UnlockCostData,
} from "../types";
import ConfirmPassword, { wrongMasterPassword } from "./ConfirmPassword";
import { ChangePassword, RecoveryKeyView } from "./Recovery";
import ImportFromBitwarden from "./Import";
import ExportBackup, { EarlierVersions } from "./Export";
import Updates from "./Updates";
import BrowserExtension from "./BrowserExtension";
import { GroupRow, focusOnMount, useReturnFocus } from "./a11y";

const AUTO_LOCK = [0, 1, 2, 5, 10, 15, 30, 60];
const CLIPBOARD = [0, 10, 20, 30, 45, 60, 90, 120, 300];
const UNLOCK_SECONDS = [1, 2, 3, 5];
const QUICK_UNLOCK_DAYS = [1, 3, 7, 14, 30, 60, 90];

function MasterPassword({ onChanged }: { onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState(false);
  const button = useReturnFocus(open);
  return (
    <GroupRow label="Master password">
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
        <button type="button" ref={button} onClick={() => (setOpen(true), setDone(false))}>
          Change…
        </button>
      )}
      {/* Always there: screen readers only announce changes to a region they know. */}
      <span className="muted small" role="status">
        {done && " Password changed. If someone else may know the old one, also delete earlier versions under Backup."}
      </span>
    </GroupRow>
  );
}

/** How long unlocking takes, which is also what each password guess costs. */
function UnlockTime({ onChanged, onError }: { onChanged: () => void; onError: (e: unknown) => void }) {
  const [cost, setCost] = useState<UnlockCostData | null>(null);
  const [open, setOpen] = useState(false);
  const button = useReturnFocus(open);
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
      setError(wrongMasterPassword(err));
    } finally {
      setBusy(false);
    }
  };

  if (!cost) return null;
  return (
    <GroupRow label="Unlock time">
      <p className="hint muted" id="unlock-cost">
        Each password guess takes {cost.memoryMib} MiB of memory and {cost.passes} passes. A longer unlock
        time makes a stolen vault file harder to crack.
      </p>
      {open ? (
        <form className="change-password" onSubmit={submit}>
          <label htmlFor="unlock-seconds">Time to unlock on this computer</label>
          <select
            id="unlock-seconds"
            autoFocus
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
          {error && <p className="error" role="alert">{error}</p>}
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
        <button type="button" ref={button} onClick={() => (setOpen(true), setResult(null))}>
          Change…
        </button>
      )}
      <span className="muted small" role="status">
        {result && ` ${result}`}
      </span>
    </GroupRow>
  );
}

function RecoveryKeySetting({ onChanged, onError }: { onChanged: () => void; onError: (e: unknown) => void }) {
  const [has, setHas] = useState<boolean | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  const [asking, setAsking] = useState<"create" | "replace" | "remove" | null>(null);
  const createButton = useReturnFocus(shown !== null || asking !== null);

  const refresh = useCallback(() => {
    api.hasRecoveryKey().then(setHas).catch(onError);
  }, [onError]);
  useEffect(refresh, [refresh]);

  const submit = async (password: string) => {
    if (asking === "create") setShown(await api.createRecoveryKey(password));
    else if (asking === "replace") setShown(await api.replaceRecoveryKey(password));
    else await api.removeRecoveryKey(password);
    // The other two re-encrypt the vault, which turns quick unlock off.
    if (asking !== "create") onChanged();
    setAsking(null);
    refresh();
  };

  if (has === null) return null;
  return (
    <GroupRow label="Recovery key">
      {shown ? (
        <RecoveryKeyView
          recoveryKey={shown}
          onDone={() => {
            setShown(null);
            refresh();
          }}
        />
      ) : asking ? (
        <ConfirmPassword
          submitLabel={{ create: "Create key", replace: "Replace recovery key", remove: "Remove recovery key" }[asking]}
          onSubmit={submit}
          onCancel={() => setAsking(null)}
        >
          {asking !== "create" && (
            <p className="hint">
              {asking === "replace"
                ? "Your old recovery key will stop working."
                : "Your recovery key will stop working. A forgotten master password then means the vault is lost."}{" "}
              This also turns off quick unlock; turn it on again afterwards.
            </p>
          )}
        </ConfirmPassword>
      ) : (
        <>
          <p className="hint muted" id="recovery-status">
            {has
              ? "Set. It opens the vault if you forget your master password."
              : "Not set. Without one, a forgotten master password means the vault is lost."}
          </p>
          <div className="row">
            <button type="button" ref={createButton} onClick={() => setAsking(has ? "replace" : "create")}>
              {has ? "Replace…" : "Create recovery key"}
            </button>
            {has && (
              <button type="button" className="link" onClick={() => setAsking("remove")}>
                Remove…
              </button>
            )}
          </div>
        </>
      )}
    </GroupRow>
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
  const [asking, setAsking] = useState(false);

  const refresh = useCallback(() => {
    api.quickUnlockStatus().then(setStatus).catch(onError);
  }, [onError]);
  useEffect(refresh, [refresh]);

  const enable = async (password: string) => {
    try {
      await api.enableQuickUnlock(password);
    } catch (e) {
      // Closing the OS prompt is a change of mind, not an error.
      if (!(isApiError(e) && e.kind === "cancelled")) throw e;
    }
    setAsking(false);
    refresh();
  };
  const disable = async () => {
    setBusy(true);
    try {
      await api.disableQuickUnlock();
    } catch (e) {
      onError(e);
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
                checked={status.enabled || asking}
                disabled={busy}
                onChange={() => (status.enabled ? void disable() : setAsking(!asking))}
              />
              Unlock with {KEYSTORE_NAME[kind]}
            </label>
            {asking && (
              <ConfirmPassword
                submitLabel="Turn on quick unlock"
                busyLabel={`Waiting for ${KEYSTORE_NAME[kind]}…`}
                onSubmit={enable}
                onCancel={() => setAsking(false)}
              />
            )}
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
  focusOnOpen = false,
  onError,
  onImported,
}: {
  focusOnOpen?: boolean;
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
        <h2 ref={focusOnOpen ? focusOnMount : undefined} tabIndex={-1}>
          Settings
        </h2>
        <span className="muted small" role="status">
          {saved && "Saved"}
        </span>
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

      <GroupRow label="Closing the window">
        <label className="checkbox">
          <input
            type="checkbox"
            aria-describedby="keep-running-hint"
            checked={settings.keepRunning}
            onChange={(e) => update({ keepRunning: e.target.checked })}
          />{" "}
          Keep DeadBolt running in the tray
        </label>
        <p className="hint muted" id="keep-running-hint">
          The vault stays unlocked until it locks as set above. If your desktop shows no tray icons, start
          DeadBolt again to get the window back.
        </p>
      </GroupRow>

      <MasterPassword onChanged={() => setQuickUnlockKey((k) => k + 1)} />
      <UnlockTime onChanged={() => setQuickUnlockKey((k) => k + 1)} onError={onError} />
      <RecoveryKeySetting onChanged={() => setQuickUnlockKey((k) => k + 1)} onError={onError} />
      <QuickUnlock
        key={quickUnlockKey}
        days={settings.quickUnlockDays}
        onDays={(quickUnlockDays) => update({ quickUnlockDays })}
        onError={onError}
      />
      <BrowserExtension onError={onError} />
      <GroupRow label="Import">
        <ImportFromBitwarden onImported={onImported} />
      </GroupRow>
      <GroupRow label="Backup">
        <ExportBackup />
        <EarlierVersions onError={onError} />
      </GroupRow>
      <GroupRow label="Updates">
        <Updates enabled={settings.checkForUpdates} onToggle={(checkForUpdates) => update({ checkForUpdates })} />
      </GroupRow>
    </div>
  );
}
