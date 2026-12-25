import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import type { Generated, PassphraseOptions, PasswordOptions } from "../types";

const DEFAULT_PASSWORD: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};
const DEFAULT_PASSPHRASE: PassphraseOptions = { words: 5, separator: "-", capitalize: false, includeNumber: false };

function strengthLabel(bits: number): string {
  if (bits < 50) return "Weak";
  if (bits < 70) return "Fair";
  if (bits < 100) return "Strong";
  return "Very strong";
}

/** Generates in Rust; this only shows the result and the options. */
export default function Generator({ onUse, onError }: { onUse: (value: string) => void; onError: (e: unknown) => void }) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [pw, setPw] = useState(DEFAULT_PASSWORD);
  const [pp, setPp] = useState(DEFAULT_PASSPHRASE);
  const [result, setResult] = useState<Generated | null>(null);

  const noClasses = !pw.uppercase && !pw.lowercase && !pw.digits && !pw.symbols;

  const generate = useCallback(async () => {
    if (mode === "password" && noClasses) {
      setResult(null);
      return;
    }
    try {
      setResult(mode === "password" ? await api.generatePassword(pw) : await api.generatePassphrase(pp));
    } catch (e) {
      onError(e);
    }
  }, [mode, pw, pp, noClasses, onError]);

  useEffect(() => {
    void generate();
  }, [generate]);

  const check = (key: keyof PasswordOptions, label: string) => (
    <label className="inline">
      <input type="checkbox" checked={pw[key] as boolean} onChange={(e) => setPw({ ...pw, [key]: e.target.checked })} />
      {label}
    </label>
  );

  return (
    <div className="generator" role="group" aria-label="Password generator">
      <div className="tabs">
        <button type="button" aria-pressed={mode === "password"} className={mode === "password" ? "active" : ""} onClick={() => setMode("password")}>
          Password
        </button>
        <button type="button" aria-pressed={mode === "passphrase"} className={mode === "passphrase" ? "active" : ""} onClick={() => setMode("passphrase")}>
          Passphrase
        </button>
      </div>

      <div className="generated">
        <code>{result?.value ?? "—"}</code>
        {result && (
          <span className="muted small">
            {strengthLabel(result.entropyBits)} · {Math.floor(result.entropyBits)} bits
          </span>
        )}
      </div>

      {mode === "password" ? (
        <div className="options">
          <label className="inline">
            Length
            <input
              type="range"
              min={8}
              max={128}
              value={pw.length}
              onChange={(e) => setPw({ ...pw, length: Number(e.target.value) })}
            />
            {pw.length}
          </label>
          {check("uppercase", "A–Z")}
          {check("lowercase", "a–z")}
          {check("digits", "0–9")}
          {check("symbols", "!@#$")}
          {check("excludeAmbiguous", "Avoid look-alikes (0 O 1 l I)")}
          {noClasses && <p className="hint error" role="alert">Choose at least one character type.</p>}
        </div>
      ) : (
        <div className="options">
          <label className="inline">
            Words
            <input
              type="range"
              min={3}
              max={12}
              value={pp.words}
              onChange={(e) => setPp({ ...pp, words: Number(e.target.value) })}
            />
            {pp.words}
          </label>
          <label className="inline">
            Separator
            <input
              className="short"
              maxLength={8}
              value={pp.separator}
              onChange={(e) => setPp({ ...pp, separator: e.target.value })}
            />
          </label>
          <label className="inline">
            <input type="checkbox" checked={pp.capitalize} onChange={(e) => setPp({ ...pp, capitalize: e.target.checked })} />
            Capitalize
          </label>
          <label className="inline">
            <input
              type="checkbox"
              checked={pp.includeNumber}
              onChange={(e) => setPp({ ...pp, includeNumber: e.target.checked })}
            />
            Include a number
          </label>
        </div>
      )}

      <div className="row end">
        <button type="button" onClick={generate}>
          Regenerate
        </button>
        <button type="button" className="primary" disabled={!result} onClick={() => result && onUse(result.value)}>
          Use this
        </button>
      </div>
      <p className="muted small">Passphrase words: EFF Large Wordlist, CC BY 3.0 US.</p>
    </div>
  );
}
