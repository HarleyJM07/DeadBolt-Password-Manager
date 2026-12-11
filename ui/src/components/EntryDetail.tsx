import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { EntryView, FieldRef, Folder } from "../types";
import { Icon } from "./Icon";

/** Revealed values hide themselves after this long. */
const REVEAL_SECONDS = 30;

export default function EntryDetail({
  id,
  folders,
  onEdit,
  onAction,
  onError,
}: {
  id: string;
  folders: Folder[];
  onEdit: () => void;
  /** Run a change; `closes` clears the pane afterwards. */
  onAction: (action: () => Promise<unknown>, closes: boolean) => void;
  onError: (e: unknown) => void;
}) {
  const [entry, setEntry] = useState<EntryView | null>(null);

  useEffect(() => {
    api.getEntry(id).then(setEntry).catch(onError);
  }, [id, onError]);

  if (!entry) return null;
  const trashed = entry.deletedAt !== null;
  const folder = folders.find((f) => f.id === entry.folderId);
  const { login, card, identity } = entry;
  const secret = (label: string, field: FieldRef, has: boolean, key: string = label) =>
    has && <SecretField key={key} label={label} entryId={entry.id} field={field} onError={onError} />;

  return (
    <article className="detail">
      <header>
        <h2>{entry.title || <em className="muted">Untitled</em>}</h2>
        <div className="row">
          {trashed ? (
            <>
              <button onClick={() => onAction(() => api.restoreEntry(entry.id), false)}>Restore</button>
              <button className="danger" onClick={() => onAction(() => api.deleteEntry(entry.id), true)}>
                Delete forever
              </button>
            </>
          ) : (
            <>
              <button
                title={entry.favorite ? "Remove from favorites" : "Add to favorites"}
                onClick={() => onAction(() => api.setFavorite(entry.id, !entry.favorite), false)}
              >
                <Icon name="star" filled={entry.favorite} />
              </button>
              <button onClick={onEdit}>Edit</button>
              <button className="danger" onClick={() => onAction(() => api.trashEntry(entry.id), true)}>
                Move to trash
              </button>
            </>
          )}
        </div>
      </header>

      {login && (
        <>
          <Field label="Username" value={login.username} />
          {secret("Password", "password", login.hasPassword)}
          {login.urls.map((url, i) => (
            <Field key={i} label={i === 0 ? "Website" : ""} value={url} />
          ))}
        </>
      )}

      {card && (
        <>
          <Field label="Cardholder" value={card.cardholderName} />
          <Field label="Brand" value={card.brand} />
          {secret("Number", "cardNumber", card.hasNumber)}
          <Field
            label="Expires"
            value={
              card.expMonth || card.expYear
                ? `${card.expMonth ? String(card.expMonth).padStart(2, "0") : "--"}/${card.expYear ?? "----"}`
                : ""
            }
          />
          {secret("Security code", "cvv", card.hasCvv)}
          {secret("PIN", "pin", card.hasPin)}
        </>
      )}

      {identity && (
        <>
          <Field
            label="Name"
            value={[identity.honorific, identity.firstName, identity.middleName, identity.lastName]
              .filter(Boolean)
              .join(" ")}
          />
          <Field label="Email" value={identity.email} />
          <Field label="Phone" value={identity.phone} />
          <Field
            label="Address"
            value={[
              identity.address.line1,
              identity.address.line2,
              [identity.address.city, identity.address.region, identity.address.postalCode].filter(Boolean).join(" "),
              identity.address.country,
            ]
              .filter(Boolean)
              .join("\n")}
          />
          {secret("Date of birth", "dateOfBirth", identity.hasDateOfBirth)}
          {secret("Passport number", "passportNumber", identity.hasPassportNumber)}
          {secret("Driver's license", "licenseNumber", identity.hasLicenseNumber)}
          {secret("National ID", "nationalId", identity.hasNationalId)}
        </>
      )}

      {entry.customFields.map((f, i) =>
        f.isSecret ? (
          secret(f.name || "Custom field", { custom: i }, f.hasValue, `custom-${i}`)
        ) : (
          <Field key={`custom-${i}`} label={f.name || "Custom field"} value={f.value ?? ""} />
        ),
      )}

      {secret("Notes", "notes", entry.hasNotes)}

      <footer className="muted small">
        {folder && <div>Folder: {folder.name}</div>}
        {entry.tags.length > 0 && <div>Tags: {entry.tags.join(", ")}</div>}
        <div>Modified {new Date(entry.updatedAt * 1000).toLocaleString()}</div>
        <div>Created {new Date(entry.createdAt * 1000).toLocaleString()}</div>
        {trashed && <div>Moved to trash {new Date(entry.deletedAt! * 1000).toLocaleString()}</div>}
      </footer>
    </article>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  if (!value) return null;
  return (
    <div className="field">
      <div className="label">{label}</div>
      <div className="value secret">
        <span>{value}</span>
        <CopyButton copy={() => api.copyText(value)} />
      </div>
    </div>
  );
}

/** Shows "Copied" briefly after a successful copy. */
function CopyButton({ copy, onError }: { copy: () => Promise<void>; onError?: (e: unknown) => void }) {
  const [copied, setCopied] = useState(false);
  const click = async () => {
    try {
      await copy();
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch (e) {
      onError?.(e);
    }
  };
  return (
    <button className="link small copy" onClick={click} title="Copy">
      {copied ? "Copied" : <Icon name="copy" />}
    </button>
  );
}

/**
 * A secret is fetched from Rust only when the user clicks Reveal, and the
 * value is dropped when hidden, after REVEAL_SECONDS, or on unmount
 * (switching entries, locking).
 */
function SecretField({
  label,
  entryId,
  field,
  onError,
}: {
  label: string;
  entryId: string;
  field: FieldRef;
  onError: (e: unknown) => void;
}) {
  const [value, setValue] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);

  const hide = () => {
    window.clearTimeout(timer.current);
    setValue(null);
  };
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const reveal = async () => {
    try {
      setValue(await api.revealField(entryId, field));
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setValue(null), REVEAL_SECONDS * 1000);
    } catch (e) {
      onError(e);
    }
  };

  return (
    <div className="field">
      <div className="label">{label}</div>
      <div className="value secret">
        <span className={value === null ? "masked" : "revealed"}>{value ?? "••••••••"}</span>
        <span className="row">
          <button className="link small" onClick={value === null ? reveal : hide}>
            {value === null ? "Reveal" : "Hide"}
          </button>
          {/* Copied in Rust: no need to reveal first, and the value never reaches the UI. */}
          <CopyButton copy={() => api.copyField(entryId, field)} onError={onError} />
        </span>
      </div>
    </div>
  );
}
