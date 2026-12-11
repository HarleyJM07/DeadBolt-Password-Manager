import { useCallback, useEffect, useMemo, useState } from "react";
import { api, errorMessage, isApiError } from "../api";
import type { EntrySummary, EntryType, Folder } from "../types";
import EntryDetail from "./EntryDetail";
import EntryEditor from "./EntryEditor";
import { FolderSidebar, descendantsOf } from "./Folders";
import { Icon, TYPE_ICON } from "./Icon";
import Settings from "./Settings";
import { useAvailableUpdate } from "./Updates";

export type Filter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "type"; type: EntryType }
  | { kind: "folder"; id: string }
  | { kind: "tag"; tag: string }
  | { kind: "trash" };

type Pane =
  | { mode: "none" }
  | { mode: "view"; id: string }
  | { mode: "edit"; id: string }
  | { mode: "new" }
  | { mode: "settings" };

/** Activity is reported at most this often; auto-lock is in minutes. */
const ACTIVITY_REPORT_MS = 20_000;
const ACTIVITY_EVENTS = ["keydown", "mousedown", "mousemove", "wheel", "touchstart"] as const;

const TYPE_LABELS: Record<EntryType, string> = { login: "Logins", card: "Cards", identity: "Identities" };

export default function Main({ onLock, onLockedElsewhere }: { onLock: () => void; onLockedElsewhere: () => void }) {
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const [query, setQuery] = useState("");
  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [folders, setFolders] = useState<Folder[]>([]);
  const [tags, setTags] = useState<string[]>([]);
  const [pane, setPane] = useState<Pane>({ mode: "none" });
  const update = useAvailableUpdate();
  const [error, setError] = useState<{ message: string; changedOnDisk: boolean } | null>(null);
  // Bumped after every change so lists and the open entry reload.
  const [version, setVersion] = useState(0);
  const changed = useCallback(() => setVersion((v) => v + 1), []);

  const report = useCallback(
    (e: unknown) => {
      if (isApiError(e) && (e.kind === "locked" || e.kind === "noVault")) {
        onLockedElsewhere();
        return;
      }
      setError({ message: errorMessage(e), changedOnDisk: isApiError(e) && e.kind === "changedOnDisk" });
    },
    [onLockedElsewhere],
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

  const isTrash = filter.kind === "trash";
  useEffect(() => {
    let cancelled = false;
    Promise.all([api.listEntries(isTrash ? null : query, isTrash), api.listFolders(), api.listTags()])
      .then(([e, f, t]) => {
        if (cancelled) return;
        setEntries(e);
        setFolders(f);
        setTags(t);
      })
      .catch(report);
    return () => {
      cancelled = true;
    };
  }, [query, isTrash, version, report]);

  const visible = useMemo(() => {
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

  const run = async (action: () => Promise<unknown>) => {
    try {
      setError(null);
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

  return (
    <div className="main">
      <aside className="sidebar">
        <nav>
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

          <h3 />
          <SidebarItem active={isTrash} onClick={() => select({ kind: "trash" })}>
            <Icon name="trash" /> Trash
          </SidebarItem>
        </nav>
        {update && pane.mode !== "settings" && (
          <button className="update-notice" id="update-notice" onClick={() => setPane({ mode: "settings" })}>
            DeadBolt {update.version} is available
          </button>
        )}
        <button
          className={`sidebar-item ${pane.mode === "settings" ? "active" : ""}`}
          onClick={() => setPane({ mode: "settings" })}
        >
          <Icon name="settings" /> Settings
        </button>
        <button className="lock-button" onClick={onLock}>
          <Icon name="lock" /> Lock
        </button>
      </aside>

      <section className="list">
        <div className="list-header">
          {isTrash ? (
            <>
              <strong>Trash</strong>
              <span className="muted small">Deleted after 30 days</span>
              <button
                disabled={entries.length === 0}
                onClick={() =>
                  run(async () => {
                    await api.emptyTrash();
                    setPane({ mode: "none" });
                  })
                }
              >
                Empty trash
              </button>
            </>
          ) : (
            <>
              <input
                type="search"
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
        <ul>
          {visible.map((e) => (
            <li
              key={e.id}
              className={(pane.mode === "view" || pane.mode === "edit") && pane.id === e.id ? "selected" : ""}
              onClick={() => setPane({ mode: "view", id: e.id })}
            >
              <span className="type-icon">
                <Icon name={TYPE_ICON[e.entryType]} />
              </span>
              <span className="text">
                <span className="title">
                  {e.title || <em className="muted">Untitled</em>}
                  {e.favorite && (
                    <span className="fav">
                      <Icon name="star" filled title="Favorite" />
                    </span>
                  )}
                </span>
                <span className="subtitle muted">{e.subtitle || e.urlHost}</span>
              </span>
            </li>
          ))}
          {visible.length === 0 && <li className="empty muted">Nothing here.</li>}
        </ul>
      </section>

      <section className="pane">
        {error && (
          <div className="banner error">
            <span>{error.message}</span>
            {error.changedOnDisk && (
              <button onClick={overwrite} title="Replace the file on disk with what this window has">
                Overwrite file
              </button>
            )}
            <button className="link" onClick={() => setError(null)}>
              Dismiss
            </button>
          </div>
        )}
        {pane.mode === "view" && (
          <EntryDetail
            key={`${pane.id}:${version}`}
            id={pane.id}
            folders={folders}
            onEdit={() => setPane({ mode: "edit", id: pane.id })}
            onAction={(action, closes) =>
              run(async () => {
                await action();
                if (closes) setPane({ mode: "none" });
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
              setPane({ mode: "view", id });
            }}
            onCancel={() => setPane(pane.mode === "edit" ? { mode: "view", id: pane.id } : { mode: "none" })}
            onError={report}
          />
        )}
        {pane.mode === "settings" && <Settings onError={report} onImported={changed} />}
        {pane.mode === "none" && <div className="center-screen muted">Select an item</div>}
      </section>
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
    <button className={`sidebar-item ${active ? "active" : ""}`} onClick={onClick}>
      {children}
    </button>
  );
}
