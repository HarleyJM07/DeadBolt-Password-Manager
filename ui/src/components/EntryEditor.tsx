import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api } from "../api";
import type { Address, EntryInput, EntryType, EntryView, Folder, SecretInput } from "../types";
import { folderTree } from "./Folders";
import Generator from "./Generator";

/**
 * Secret fields start as `null`: "keep what's stored". The editor never
 * loads existing secrets; typing a value replaces it, and "Clear" sends "".
 */
interface Secret {
  value: SecretInput;
  /** Whether a value is already stored. */
  had: boolean;
}
const fresh = (): Secret => ({ value: null, had: false });
const existing = (had: boolean): Secret => ({ value: null, had });

interface CustomFieldForm {
  name: string;
  isSecret: boolean;
  value: SecretInput;
  had: boolean;
  from: number | null;
}

interface Form {
  type: EntryType;
  title: string;
  favorite: boolean;
  folderId: string | null;
  tags: string;
  notes: Secret;
  customFields: CustomFieldForm[];
  username: string;
  urls: string;
  password: Secret;
  cardholderName: string;
  brand: string;
  expMonth: string;
  expYear: string;
  number: Secret;
  cvv: Secret;
  pin: Secret;
  honorific: string;
  firstName: string;
  middleName: string;
  lastName: string;
  email: string;
  phone: string;
  address: Address;
  dateOfBirth: Secret;
  passportNumber: Secret;
  licenseNumber: Secret;
  nationalId: Secret;
}

const EMPTY_ADDRESS: Address = { line1: "", line2: "", city: "", region: "", postalCode: "", country: "" };

function emptyForm(folderId: string | null): Form {
  return {
    type: "login",
    title: "",
    favorite: false,
    folderId,
    tags: "",
    notes: fresh(),
    customFields: [],
    username: "",
    urls: "",
    password: fresh(),
    cardholderName: "",
    brand: "",
    expMonth: "",
    expYear: "",
    number: fresh(),
    cvv: fresh(),
    pin: fresh(),
    honorific: "",
    firstName: "",
    middleName: "",
    lastName: "",
    email: "",
    phone: "",
    address: { ...EMPTY_ADDRESS },
    dateOfBirth: fresh(),
    passportNumber: fresh(),
    licenseNumber: fresh(),
    nationalId: fresh(),
  };
}

function formFromView(v: EntryView): Form {
  const f = emptyForm(v.folderId);
  f.type = v.entryType;
  f.title = v.title;
  f.favorite = v.favorite;
  f.tags = v.tags.join(", ");
  f.notes = existing(v.hasNotes);
  f.customFields = v.customFields.map((c, i) => ({
    name: c.name,
    isSecret: c.isSecret,
    // Non-secret values are already known; secret ones stay unloaded.
    value: c.isSecret ? null : (c.value ?? ""),
    had: c.hasValue,
    from: i,
  }));
  if (v.login) {
    f.username = v.login.username;
    f.urls = v.login.urls.join("\n");
    f.password = existing(v.login.hasPassword);
  }
  if (v.card) {
    f.cardholderName = v.card.cardholderName;
    f.brand = v.card.brand;
    f.expMonth = v.card.expMonth?.toString() ?? "";
    f.expYear = v.card.expYear?.toString() ?? "";
    f.number = existing(v.card.hasNumber);
    f.cvv = existing(v.card.hasCvv);
    f.pin = existing(v.card.hasPin);
  }
  if (v.identity) {
    const i = v.identity;
    Object.assign(f, {
      honorific: i.honorific,
      firstName: i.firstName,
      middleName: i.middleName,
      lastName: i.lastName,
      email: i.email,
      phone: i.phone,
      address: { ...i.address },
      dateOfBirth: existing(i.hasDateOfBirth),
      passportNumber: existing(i.hasPassportNumber),
      licenseNumber: existing(i.hasLicenseNumber),
      nationalId: existing(i.hasNationalId),
    });
  }
  return f;
}

const toNumber = (s: string): number | null => (s.trim() === "" ? null : Number(s));

function toInput(f: Form, originalType: EntryType | null): EntryInput {
  // After a type change nothing type-specific is kept, so "unchanged" means empty.
  const keep = (s: Secret) => (originalType === f.type ? s.value : (s.value ?? ""));
  const kind: EntryInput["kind"] =
    f.type === "login"
      ? { login: { username: f.username, urls: f.urls.split("\n"), password: keep(f.password) } }
      : f.type === "card"
        ? {
            card: {
              cardholderName: f.cardholderName,
              brand: f.brand,
              expMonth: toNumber(f.expMonth),
              expYear: toNumber(f.expYear),
              number: keep(f.number),
              cvv: keep(f.cvv),
              pin: keep(f.pin),
            },
          }
        : {
            identity: {
              honorific: f.honorific,
              firstName: f.firstName,
              middleName: f.middleName,
              lastName: f.lastName,
              email: f.email,
              phone: f.phone,
              address: f.address,
              dateOfBirth: keep(f.dateOfBirth),
              passportNumber: keep(f.passportNumber),
              licenseNumber: keep(f.licenseNumber),
              nationalId: keep(f.nationalId),
            },
          };
  return {
    title: f.title,
    favorite: f.favorite,
    folderId: f.folderId,
    tags: f.tags.split(","),
    notes: f.notes.value,
    customFields: f.customFields.map((c) => ({ name: c.name, isSecret: c.isSecret, value: c.value, from: c.from })),
    kind,
  };
}

export default function EntryEditor({
  id,
  folders,
  defaultFolderId,
  onSaved,
  onCancel,
  onError,
}: {
  id: string | null;
  folders: Folder[];
  defaultFolderId: string | null;
  onSaved: (id: string) => void;
  onCancel: () => void;
  onError: (e: unknown) => void;
}) {
  const [form, setForm] = useState<Form | null>(id ? null : emptyForm(defaultFolderId));
  const [originalType, setOriginalType] = useState<EntryType | null>(null);
  const [saving, setSaving] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);

  useEffect(() => {
    if (!id) return;
    api
      .getEntry(id)
      .then((v) => {
        setForm(formFromView(v));
        setOriginalType(v.entryType);
      })
      .catch(onError);
  }, [id, onError]);

  if (!form) return null;
  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm({ ...form, [key]: value });
  const text = (key: keyof Form, label: string, props: { type?: string; placeholder?: string } = {}) => (
    <Row label={label}>
      <input
        type={props.type ?? "text"}
        placeholder={props.placeholder}
        value={form[key] as string}
        onChange={(e) => set(key, e.target.value as never)}
      />
    </Row>
  );
  const secret = (key: keyof Form, label: string, extra?: ReactNode, multiline = false) => (
    <Row label={label}>
      <SecretBox
        secret={form[key] as Secret}
        onChange={(s) => set(key, s as never)}
        extra={extra}
        multiline={multiline}
      />
    </Row>
  );
  const isValidMonth = form.expMonth === "" || (Number(form.expMonth) >= 1 && Number(form.expMonth) <= 12);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving || !isValidMonth) return;
    setSaving(true);
    try {
      onSaved(await api.saveEntry(id, toInput(form, originalType)));
    } catch (err) {
      onError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className="editor" onSubmit={submit}>
      <header>
        <h2>{id ? "Edit item" : "New item"}</h2>
        <div className="row">
          <button type="button" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={saving || !isValidMonth}>
            {saving ? "Saving…" : "Save"}
          </button>
        </div>
      </header>

      <Row label="Type">
        <select value={form.type} onChange={(e) => set("type", e.target.value as EntryType)}>
          <option value="login">Login</option>
          <option value="card">Card</option>
          <option value="identity">Identity</option>
        </select>
      </Row>
      {id && originalType !== form.type && (
        <p className="hint error">Changing the type discards this item's {originalType} fields when you save.</p>
      )}
      {text("title", "Title")}

      {form.type === "login" && (
        <>
          {text("username", "Username")}
          {secret(
            "password",
            "Password",
            <button type="button" className="link small" onClick={() => setShowGenerator(!showGenerator)}>
              Generate…
            </button>,
          )}
          {showGenerator && (
            <Generator
              onUse={(value) => {
                set("password", { ...form.password, value });
                setShowGenerator(false);
              }}
              onError={onError}
            />
          )}
          <Row label="Websites">
            <textarea
              rows={2}
              placeholder="One per line"
              value={form.urls}
              onChange={(e) => set("urls", e.target.value)}
            />
          </Row>
        </>
      )}

      {form.type === "card" && (
        <>
          {text("cardholderName", "Cardholder")}
          {text("brand", "Brand", { placeholder: "Visa, Mastercard…" })}
          {secret("number", "Number")}
          <Row label="Expires">
            <div className="row">
              <input
                className="short"
                inputMode="numeric"
                placeholder="MM"
                value={form.expMonth}
                onChange={(e) => set("expMonth", e.target.value.replace(/\D/g, "").slice(0, 2))}
              />
              <input
                className="short"
                inputMode="numeric"
                placeholder="YYYY"
                value={form.expYear}
                onChange={(e) => set("expYear", e.target.value.replace(/\D/g, "").slice(0, 4))}
              />
            </div>
          </Row>
          {!isValidMonth && <p className="hint error">Month must be 1–12.</p>}
          {secret("cvv", "Security code")}
          {secret("pin", "PIN")}
        </>
      )}

      {form.type === "identity" && (
        <>
          {text("honorific", "Title", { placeholder: "Mr, Ms, Dr…" })}
          {text("firstName", "First name")}
          {text("middleName", "Middle name")}
          {text("lastName", "Last name")}
          {text("email", "Email", { type: "email" })}
          {text("phone", "Phone", { type: "tel" })}
          {(
            [
              ["line1", "Address"],
              ["line2", ""],
              ["city", "City"],
              ["region", "State / region"],
              ["postalCode", "Postal code"],
              ["country", "Country"],
            ] as [keyof Address, string][]
          ).map(([key, label]) => (
            <Row key={key} label={label}>
              <input
                value={form.address[key]}
                onChange={(e) => set("address", { ...form.address, [key]: e.target.value })}
              />
            </Row>
          ))}
          {secret("dateOfBirth", "Date of birth")}
          {secret("passportNumber", "Passport number")}
          {secret("licenseNumber", "Driver's license")}
          {secret("nationalId", "National ID")}
        </>
      )}

      <h3>Custom fields</h3>
      {form.customFields.map((c, i) => {
        const update = (patch: Partial<CustomFieldForm>) =>
          set(
            "customFields",
            form.customFields.map((x, j) => (j === i ? { ...x, ...patch } : x)),
          );
        return (
          <div key={i} className="custom-field">
            <input placeholder="Name" value={c.name} onChange={(e) => update({ name: e.target.value })} />
            {c.isSecret ? (
              <SecretBox secret={{ value: c.value, had: c.had }} onChange={(s) => update({ value: s.value })} />
            ) : (
              <input
                placeholder="Value"
                value={c.value ?? ""}
                onChange={(e) => update({ value: e.target.value })}
              />
            )}
            <label className="inline">
              <input type="checkbox" checked={c.isSecret} onChange={(e) => update({ isSecret: e.target.checked })} />
              Hidden
            </label>
            <button
              type="button"
              className="link danger small"
              onClick={() => set("customFields", form.customFields.filter((_, j) => j !== i))}
            >
              Remove
            </button>
          </div>
        );
      })}
      <button
        type="button"
        className="link small"
        onClick={() =>
          set("customFields", [...form.customFields, { name: "", isSecret: false, value: "", had: false, from: null }])
        }
      >
        + Add field
      </button>

      <h3>Organize</h3>
      <Row label="Folder">
        <select value={form.folderId ?? ""} onChange={(e) => set("folderId", e.target.value || null)}>
          <option value="">No folder</option>
          {folderTree(folders).map(({ folder, depth }) => (
            <option key={folder.id} value={folder.id}>
              {"  ".repeat(depth) + folder.name}
            </option>
          ))}
        </select>
      </Row>
      <Row label="Tags">
        <input placeholder="Comma-separated" value={form.tags} onChange={(e) => set("tags", e.target.value)} />
      </Row>
      <Row label="">
        <label className="inline">
          <input type="checkbox" checked={form.favorite} onChange={(e) => set("favorite", e.target.checked)} />
          Favorite
        </label>
      </Row>
      {secret("notes", "Notes", undefined, true)}
    </form>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="form-row">
      <label>{label}</label>
      <div>{children}</div>
    </div>
  );
}

function SecretBox({
  secret,
  onChange,
  extra,
  multiline = false,
}: {
  secret: Secret;
  onChange: (s: Secret) => void;
  extra?: ReactNode;
  multiline?: boolean;
}) {
  const [show, setShow] = useState(false);
  const unchanged = secret.value === null;
  const clearing = secret.value === "" && secret.had;
  return (
    <div className="secret-box">
      <div className="row">
        {multiline ? (
          // A textarea can't be type="password"; mask it with CSS instead.
          <textarea
            rows={4}
            className={show ? "" : "masked-text"}
            autoComplete="off"
            spellCheck={false}
            placeholder={unchanged && secret.had ? "Unchanged — type to replace" : ""}
            value={secret.value ?? ""}
            onChange={(e) => onChange({ ...secret, value: e.target.value })}
          />
        ) : (
          <input
            type={show ? "text" : "password"}
            autoComplete="off"
            placeholder={unchanged && secret.had ? "Unchanged — type to replace" : ""}
            value={secret.value ?? ""}
            onChange={(e) => onChange({ ...secret, value: e.target.value })}
          />
        )}
        <button type="button" className="link small" onClick={() => setShow(!show)}>
          {show ? "Hide" : "Show"}
        </button>
        {extra}
      </div>
      {secret.had && !unchanged && (
        <div className="hint">
          {clearing ? "Will be cleared. " : "Will replace the saved value. "}
          <button type="button" className="link small" onClick={() => onChange({ ...secret, value: null })}>
            Keep saved value
          </button>
        </div>
      )}
      {secret.had && unchanged && (
        <button type="button" className="link small" onClick={() => onChange({ ...secret, value: "" })}>
          Clear
        </button>
      )}
    </div>
  );
}
