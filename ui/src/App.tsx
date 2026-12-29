import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, errorMessage } from "./api";
import { LOCKED_EVENT, type Status } from "./types";
import Setup from "./components/Setup";
import Unlock from "./components/Unlock";
import Main from "./components/Main";
import BrowserQuestion from "./components/BrowserQuestion";
import { ForcedNewPassword, RecoveryOffer } from "./components/Recovery";

/**
 * Top-level state machine: setup → locked ⇄ unlocked. Locking unmounts
 * <Main>, which drops every piece of vault data the UI was holding.
 */
export default function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [choosingVault, setChoosingVault] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Just created a vault: offer a recovery key before the main screen.
  const [offerRecovery, setOfferRecovery] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.status());
      setChoosingVault(false);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Rust can lock on its own (idle timeout, OS lock); follow it.
  useEffect(() => {
    const unlisten = listen(LOCKED_EVENT, () => void refresh());
    return () => {
      void unlisten.then((f) => f());
    };
  }, [refresh]);

  const lock = useCallback(async () => {
    await api.lock();
    await refresh();
  }, [refresh]);

  if (error) return <main className="center-screen error" role="alert">{error}</main>;
  if (!status) return <main className="center-screen muted">Loading…</main>;

  if (status.state === "noVault" || choosingVault) {
    return (
      <Setup
        onDone={(created) => {
          setOfferRecovery(created);
          void refresh();
        }}
        onCancel={status.state === "locked" ? () => setChoosingVault(false) : undefined}
      />
    );
  }
  if (status.state === "locked") {
    return (
      <Unlock
        vaultPath={status.vaultPath}
        onUnlocked={refresh}
        onOpenOther={() => setChoosingVault(true)}
      />
    );
  }
  if (status.mustChangePassword) return <ForcedNewPassword onDone={refresh} />;
  if (offerRecovery) {
    return (
      <>
        <RecoveryOffer onDone={() => setOfferRecovery(false)} />
        <BrowserQuestion />
      </>
    );
  }
  return (
    <>
      <Main olderVersion={status.olderVersion} onLock={lock} onStatusChanged={refresh} />
      <BrowserQuestion />
    </>
  );
}
