import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { EntryView, FieldRef, Folder } from "../types";
import { Icon } from "./Icon";
import { ConfirmButton } from "./a11y";

/** Revealed values hide themselves after this long. */
const REVEAL_SECONDS = 30;

export default function EntryDetail({
  id,
  version,
  focusOnOpen = false,
  folders,
  onEdit,
  onAction,
  onError,
}: {
  id: string;
  /** Changes when the entry should be loaded again. */
  version: number;
  focusOnOpen?: boolean;
  folders: Folder[];
  onEdit: () => void;
  /** Run a change; `closes` clears the pane afterwards, `done` is announced. */
  onAction: (action: () => Promise<unknown>, after?: { closes?: boolean; done?: string }) => void;
  onError: (e: unknown) => void;
}) {
  const [entry, setEntry] = useState<EntryView | null>(null);

  useEffect(() => {
    api.getEntry(id).then(setEntry).catch(onError);
  }, [id, version, onError]);

  // Restoring replaces the buttons, so the heading takes the focus then too.
  const heading = useRef<HTMLHeadingElement>(null);
  const trashed = entry && entry.deletedAt !== null;
  const wasTrashed = useRef<boolean | null>(null);
  useEffect(() => {
    if (trashed === null) return;
    if (wasTrashed.current === null ? focusOnOpen : wasTrashed.current !== trashed) heading.current?.focus();
    wasTrashed.current = trashed;
  }, [trashed, focusOnOpen]);

  if (!entry) return null;
  const folder = folders.find((f) => f.id === entry.folderId);
  const { login, card, identity } = entry;
  const secret = (label: string, field: FieldRef, has: boolean, key: string = label) =>
    has && <SecretField key={key} label={label} entryId={entry.id} field={field} onError={onError} />;

  return (
    <article className="detail">
      <header>
        <h2 ref={heading} tabIndex={-1}>
          {entry.title || <em className="muted">Untitled</em>}
        </h2>
        <div className="row">
          {trashed ? (
            <>
              <button onClick={() => onAction(() => api.restoreEntry(entry.id), { done: "Restored" })}>Restore</button>
              <ConfirmButton
                label="Delete forever"
                question="This can't be undone."
                confirmLabel="Delete"
                className="danger"
                onConfirm={() => onAction(() => api.deleteEntry(entry.id), { closes: true, done: "Deleted" })}
              />
            </>
          ) : (
            <>
              <button
                aria-label={entry.favorite ? "Remove from favorites" : "Add to favorites"}
                title={entry.favorite ? "Remove from favorites" : "Add to favorites"}
                onClick={() => onAction(() => api.setFavorite(entry.id, !entry.favorite))}
              >
                <Icon name="star" filled={entry.favorite} />
              </button>
              <button onClick={onEdit}>Edit</button>
              <button
                className="danger"
                onClick={() => onAction(() => api.trashEntry(entry.id), { closes: true, done: "Moved to trash" })}
              >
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
            <Field key={i} label={i === 0 ? "Website" : ""} name={`Website ${i + 1}`} value={url} />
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

/** `name` identifies the field to screen readers where the label can't. */
function Field({ label, name = label, value }: { label: string; name?: string; value: string }) {
  if (!value) return null;
  return (
    <div className="field">
      <div className="label">{label}</div>
      <div className="value secret">
        <span>{value}</span>
        <CopyButton name={name} copy={() => api.copyText(value)} />
      </div>
    </div>
  );
}

/** Shows "Copied" briefly after a successful copy. */
function CopyButton({
  name,
  copy,
  onError,
}: {
  name: string;
  copy: () => Promise<void>;
  onError?: (e: unknown) => void;
}) {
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
    <>
      <button className="link small copy" onClick={click} title="Copy" aria-label={`Copy ${name}`}>
        {copied ? "Copied" : <Icon name="copy" />}
      </button>
      <span className="visually-hidden" role="status">
        {copied && `${name} copied`}
      </span>
    </>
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
          <button
            className="link small"
            aria-label={`${value === null ? "Reveal" : "Hide"} ${label}`}
            onClick={value === null ? reveal : hide}
          >
            {value === null ? "Reveal" : "Hide"}
          </button>
          {/* Copied in Rust: no need to reveal first, and the value never reaches the UI. */}
          <CopyButton name={label} copy={() => api.copyField(entryId, field)} onError={onError} />
        </span>
      </div>
    </div>
  );
}
