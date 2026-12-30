import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { api, errorMessage, isApiError } from "../api";
import type { EntrySummary, EntryType, Folder } from "../types";
import EntryDetail from "./EntryDetail";
import EntryEditor from "./EntryEditor";
import EntryList from "./EntryList";
import { FolderSidebar, descendantsOf } from "./Folders";
import { Icon, TYPE_ICON } from "./Icon";
import Settings from "./Settings";
import { useAvailableUpdate } from "./Updates";
import { ConfirmButton } from "./a11y";

export type Filter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "type"; type: EntryType }
  | { kind: "folder"; id: string }
  | { kind: "tag"; tag: string }
  | { kind: "trash" };

/** `focus` moves the keyboard to the pane, when what had it is going away. */
type Pane =
  | { mode: "none" }
  | { mode: "view"; id: string; focus?: boolean }
  | { mode: "edit"; id: string }
  | { mode: "new" }
  | { mode: "settings"; focus?: boolean };

/** Activity is reported at most this often; auto-lock is in minutes. */
const ACTIVITY_REPORT_MS = 20_000;
const ACTIVITY_EVENTS = ["keydown", "mousedown", "mousemove", "wheel", "touchstart"] as const;

const TYPE_LABELS: Record<EntryType, string> = { login: "Logins", card: "Cards", identity: "Identities" };

export default function Main({
  olderVersion,
  onLock,
  onStatusChanged,
}: {
  olderVersion: boolean;
  onLock: () => void;
  /** Rust says that the app isn't in the state this screen is for, or the warning was answered. */
  onStatusChanged: () => void;
}) {
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const [query, setQuery] = useState("");
  // What Rust last listed, and whether that was the trash.
  const [listed, setListed] = useState<{ entries: EntrySummary[]; trash: boolean } | null>(null);
  const [folders, setFolders] = useState<Folder[]>([]);
  const [tags, setTags] = useState<string[]>([]);
  const [pane, setPane] = useState<Pane>({ mode: "none" });
  const isTrash = filter.kind === "trash";
  // For actions that take a while: what is open when they are done.
  const now = useRef({ pane, isTrash });
  useEffect(() => {
    now.current = { pane, isTrash };
  }, [pane, isTrash]);
  const update = useAvailableUpdate();
  const [error, setError] = useState<{ message: string; changedOnDisk: boolean } | null>(null);
  // Bumped after every change so lists and the open entry reload.
  const [version, setVersion] = useState(0);
  const changed = useCallback(() => setVersion((v) => v + 1), []);
  // Read out by screen readers after an action whose result is only visual.
  const [announcement, setAnnouncement] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLElement>(null);
  const content = useRef<HTMLElement>(null);
  useEffect(() => search.current?.focus(), []);

  const report = useCallback(
    (e: unknown) => {
      if (isApiError(e) && (e.kind === "locked" || e.kind === "noVault" || e.kind === "mustChangePassword")) {
        onStatusChanged();
        return;
      }
      setError({ message: errorMessage(e), changedOnDisk: isApiError(e) && e.kind === "changedOnDisk" });
    },
    [onStatusChanged],
  );

  // Tell Rust the user is active, so auto-lock waits.
  useEffect(() => {
    let last = 0;
    const onActivity = () => {
      const now = Date.now();
      if (now - last < ACTIVITY_REPORT_MS) return;
      last = now;
      api.reportActivity().catch(() => {});
    };
    for (const e of ACTIVITY_EVENTS) window.addEventListener(e, onActivity, { passive: true });
    return () => {
      for (const e of ACTIVITY_EVENTS) window.removeEventListener(e, onActivity);
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.listEntries(isTrash ? null : query, isTrash), api.listFolders(), api.listTags()])
      .then(([e, f, t]) => {
        if (cancelled) return;
        setListed({ entries: e, trash: isTrash });
        setFolders(f);
        setTags(t);
      })
      .catch(report);
    return () => {
      cancelled = true;
    };
  }, [query, isTrash, version, report]);

  // The other list's entries must not show here, where they could be opened:
  // null until this one's have come.
  const entries = listed?.trash === isTrash ? listed.entries : null;
  const visible = useMemo(() => {
    if (!entries) return null;
    switch (filter.kind) {
      case "favorites":
        return entries.filter((e) => e.favorite);
      case "type":
        return entries.filter((e) => e.entryType === filter.type);
      case "folder": {
        const ids = descendantsOf(folders, filter.id);
        return entries.filter((e) => e.folderId !== null && ids.has(e.folderId));
      }
      case "tag":
        return entries.filter((e) => e.tags.some((t) => t.toLowerCase() === filter.tag.toLowerCase()));
      default:
        return entries;
    }
  }, [entries, folders, filter]);

  const select = (f: Filter) => {
    setFilter(f);
    setPane({ mode: "none" });
  };

  /** The open entry is gone: clear the pane and leave the keyboard at the list. */
  const closePane = () => {
    // In a small window the list is hidden until this renders.
    flushSync(() => setPane({ mode: "none" }));
    list.current?.focus();
  };

  /**
   * An entry is gone from the list. Saving that took a moment, so something
   * else can be open by now, which stays open: also the same entry, if it was
   * opened from the trash that it went to.
   */
  const leave = (id: string, wasTrash: boolean) => {
    const { pane: open, isTrash } = now.current;
    if (isTrash !== wasTrash) return;
    if ((open.mode === "view" || open.mode === "edit") && open.id === id) closePane();
    // Its item is about to disappear, and would take the keyboard with it.
    else if (document.activeElement?.getAttribute("data-entry") === id) list.current?.focus();
  };

  /** Back from the pane to the list, on the item that was open. */
  const back = () => {
    closePane();
    list.current?.querySelector<HTMLElement>('[role="option"][tabindex="0"]')?.focus();
  };

  // In a small window, opening something hides the list that had the focus.
  const isOpen = pane.mode !== "none";
  useEffect(() => {
    if (!isOpen || getComputedStyle(list.current!).display !== "none") return;
    if (!content.current!.contains(document.activeElement)) content.current!.focus();
  }, [isOpen]);

  const run = async (action: () => Promise<unknown>) => {
    try {
      setError(null);
      setAnnouncement("");
      await action();
      changed();
    } catch (e) {
      report(e);
    }
  };

  const overwrite = () =>
    run(async () => {
      await api.overwriteVaultFile();
      setError(null);
    });

  const acceptOlder = () =>
    run(async () => {
      await api.acceptOlderVersion();
      onStatusChanged();
      content.current?.focus();
    });

  const listName =
    filter.kind === "all"
      ? "All items"
      : filter.kind === "favorites"
        ? "Favorites"
        : filter.kind === "type"
          ? TYPE_LABELS[filter.type]
          : filter.kind === "folder"
            ? `Folder ${folders.find((f) => f.id === filter.id)?.name ?? ""}`
            : filter.kind === "tag"
              ? `Tag ${filter.tag}`
              : "Trash";

  return (
    <div className={`main ${isOpen ? "open" : ""}`}>
      <h1 className="visually-hidden">DeadBolt</h1>
      <p className="visually-hidden" role="status">
        {announcement}
      </p>
      <aside className="sidebar">
        <nav aria-label="Vault">
          <SidebarItem active={filter.kind === "all"} onClick={() => select({ kind: "all" })}>
            <Icon name="all" /> All items
          </SidebarItem>
          <SidebarItem active={filter.kind === "favorites"} onClick={() => select({ kind: "favorites" })}>
            <Icon name="star" /> Favorites
          </SidebarItem>
          {(Object.keys(TYPE_LABELS) as EntryType[]).map((t) => (
            <SidebarItem
              key={t}
              active={filter.kind === "type" && filter.type === t}
              onClick={() => select({ kind: "type", type: t })}
            >
              <Icon name={TYPE_ICON[t]} /> {TYPE_LABELS[t]}
            </SidebarItem>
          ))}

          <FolderSidebar
            folders={folders}
            selected={filter.kind === "folder" ? filter.id : null}
            onSelect={(id) => select({ kind: "folder", id })}
            onCreate={(name, parentId) => run(() => api.createFolder(name, parentId))}
            onRename={(id, name) => run(() => api.renameFolder(id, name))}
            onDelete={(id) =>
              run(async () => {
                await api.deleteFolder(id);
                select({ kind: "all" });
                closePane();
                setAnnouncement("Folder deleted");
              })
            }
          />

          {tags.length > 0 && <h3>Tags</h3>}
          {tags.map((tag) => (
            <SidebarItem
              key={tag}
              active={filter.kind === "tag" && filter.tag === tag}
              onClick={() => select({ kind: "tag", tag })}
            >
              <Icon name="tag" /> {tag}
            </SidebarItem>
          ))}

          <div className="nav-gap" />
          <SidebarItem active={isTrash} onClick={() => select({ kind: "trash" })}>
            <Icon name="trash" /> Trash
          </SidebarItem>
        </nav>
        {update && pane.mode !== "settings" && (
          <button className="update-notice" id="update-notice" onClick={() => setPane({ mode: "settings", focus: true })}>
            DeadBolt {update.version} is available
          </button>
        )}
        <SidebarItem active={pane.mode === "settings"} onClick={() => setPane({ mode: "settings" })}>
          <Icon name="settings" /> Settings
        </SidebarItem>
        <button className="lock-button" onClick={onLock}>
          <Icon name="lock" /> Lock
        </button>
      </aside>

      <section className="list" ref={list} tabIndex={-1} aria-label={listName}>
        <div className={`list-header ${isTrash ? "trash" : ""}`}>
          {isTrash ? (
            <>
              <strong>Trash</strong>
              <span className="muted small">Deleted after 30 days</span>
              <ConfirmButton
                label="Empty trash"
                question={`Delete ${entries?.length === 1 ? "1 item" : `${entries?.length} items`} forever?`}
                confirmLabel="Delete all"
                disabled={!entries?.length}
                onConfirm={() =>
                  run(async () => {
                    await api.emptyTrash();
                    closePane();
                    setAnnouncement("Trash emptied");
                  })
                }
              />
            </>
          ) : (
            <>
              <input
                ref={search}
                type="search"
                autoComplete="off"
                aria-label="Search"
                placeholder="Search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <button className="primary" onClick={() => setPane({ mode: "new" })}>
                + New
              </button>
            </>
          )}
        </div>
        <p className="visually-hidden" role="status">
          {query && !isTrash && visible && `${visible.length} ${visible.length === 1 ? "item" : "items"} found`}
        </p>
        {visible && (
          <EntryList
            entries={visible}
            selected={pane.mode === "view" || pane.mode === "edit" ? pane.id : null}
            onOpen={(id) => setPane({ mode: "view", id })}
          />
        )}
      </section>

      <main className="pane" ref={content} tabIndex={-1}>
        {olderVersion && (
          <div className="banner error" role="alert">
            <span>
              This vault file is an older version than the one last used on this computer. If you didn't put it
              back yourself, a sync program or someone with access to the file did. Later changes are missing,
              and an earlier master password may be in effect again.
            </span>
            <button onClick={acceptOlder}>Use this version</button>
          </div>
        )}
        {error && (
          <div className="banner error" role="alert">
            <span>{error.message}</span>
            {error.changedOnDisk && (
              <button onClick={overwrite} title="Replace the file on disk with what this window has">
                Overwrite file
              </button>
            )}
            <button
              className="link"
              onClick={() => {
                setError(null);
                content.current?.focus();
              }}
            >
              Dismiss
            </button>
          </div>
        )}
        {/* Only shown in small windows. The editor has Cancel instead. */}
        {(pane.mode === "view" || pane.mode === "settings") && (
          <button className="link back" onClick={back}>
            ← Back to list
          </button>
        )}
        {pane.mode === "view" && (
          <EntryDetail
            key={pane.id}
            id={pane.id}
            version={version}
            focusOnOpen={pane.focus}
            folders={folders}
            onEdit={() => setPane({ mode: "edit", id: pane.id })}
            onAction={(action, { closes = false, done = "" } = {}) =>
              run(async () => {
                await action();
                if (closes) leave(pane.id, isTrash);
                setAnnouncement(done);
              })
            }
            onError={report}
          />
        )}
        {(pane.mode === "edit" || pane.mode === "new") && (
          <EntryEditor
            key={pane.mode === "edit" ? pane.id : "new"}
            id={pane.mode === "edit" ? pane.id : null}
            folders={folders}
            defaultFolderId={filter.kind === "folder" ? filter.id : null}
            onSaved={(id) => {
              changed();
              setPane({ mode: "view", id, focus: true });
              setAnnouncement("Saved");
            }}
            onCancel={() =>
              pane.mode === "edit" ? setPane({ mode: "view", id: pane.id, focus: true }) : closePane()
            }
            onError={report}
          />
        )}
        {pane.mode === "settings" && <Settings focusOnOpen={pane.focus} onError={report} onImported={changed} />}
        {pane.mode === "none" && <div className="center-screen muted">Select an item</div>}
      </main>
    </div>
  );
}

function SidebarItem({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button className={`sidebar-item ${active ? "active" : ""}`} aria-current={active || undefined} onClick={onClick}>
      {children}
    </button>
  );
}
