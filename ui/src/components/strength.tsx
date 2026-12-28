// Rules for a new vault or backup password (SPEC.md §9), shared by every
// form that sets one. Rust checks them again.

import { useEffect, useState } from "react";
import { api } from "../api";

const MIN_LENGTH = 8;
/** Lowest zxcvbn score accepted without asking; as in src-tauri/src/password.rs. */
const MIN_SCORE = 3;
const LABELS = ["Very weak", "Weak", "Fair", "Good", "Strong"];
/** Wait for a pause in typing before asking Rust. */
const DELAY_MS = 200;

export interface NewPassword {
  /** Something was typed, but not enough. */
  tooShort: boolean;
  /** 0–4, or null until it is known. */
  score: number | null;
  weak: boolean;
  /** The user wants the weak password anyway. */
  accepted: boolean;
  setAccepted: (accepted: boolean) => void;
  /** Nothing known against it. Rust has the last word. */
  ok: boolean;
}

export function useNewPassword(password: string): NewPassword {
  // Kept with the password they are about, so they never apply to another.
  const [rated, setRated] = useState<{ password: string; score: number } | null>(null);
  const [acceptedFor, setAcceptedFor] = useState<string | null>(null);
  const longEnough = [...password].length >= MIN_LENGTH;

  useEffect(() => {
    setAcceptedFor(null);
    setRated(null);
    if (!longEnough) return;
    let current = true;
    const timer = window.setTimeout(() => {
      api
        .passwordStrength(password)
        .catch(() => 0)
        .then((score) => current && setRated({ password, score }));
    }, DELAY_MS);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [password, longEnough]);

  const score = longEnough && rated?.password === password ? rated.score : null;
  const weak = score !== null && score < MIN_SCORE;
  const accepted = weak && acceptedFor === password;
  return {
    tooShort: password !== "" && !longEnough,
    score,
    weak,
    accepted,
    setAccepted: (yes) => setAcceptedFor(yes ? password : null),
    ok: longEnough && (!weak || accepted),
  };
}

/** Goes under the password box, whose error message has the id `errorId`. */
export function PasswordStrength({ value, errorId }: { value: NewPassword; errorId: string }) {
  const { tooShort, score, weak, accepted, setAccepted } = value;
  return (
    <>
      {tooShort && (
        <p className="hint error" id={errorId}>
          Use at least {MIN_LENGTH} characters.
        </p>
      )}
      {/* Always there: screen readers only announce changes to a region they know. */}
      <div role="status">
        {score !== null && (
          <p className="hint">
            <meter min={0} max={4} low={2} high={3} optimum={4} value={score} aria-hidden="true" /> Strength:{" "}
            {LABELS[score]}
          </p>
        )}
        {weak && (
          <p className="hint error">
            Easy to guess: someone with a copy of the file could open it. Several random words work well.
          </p>
        )}
      </div>
      {weak && (
        <label className="checkbox">
          <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
          Use this weak password anyway
        </label>
      )}
    </>
  );
}
