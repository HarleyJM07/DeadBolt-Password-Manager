import { useState, type FormEvent } from "react";
import type { Folder } from "../types";
import { Icon } from "./Icon";

/** The folder and every folder beneath it. */
export function descendantsOf(folders: Folder[], id: string): Set<string> {
  const ids = new Set([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const f of folders) {
      if (f.parentId && ids.has(f.parentId) && !ids.has(f.id)) {
        ids.add(f.id);
        grew = true;
      }
    }
  }
  return ids;
}

/** Folders flattened depth-first with their depth, sorted by name. */
export function folderTree(folders: Folder[]): { folder: Folder; depth: number }[] {
  const byParent = new Map<string | null, Folder[]>();
  for (const f of folders) {
    const list = byParent.get(f.parentId) ?? [];
    list.push(f);
    byParent.set(f.parentId, list);
  }
  const out: { folder: Folder; depth: number }[] = [];
  const walk = (parent: string | null, depth: number) => {
    for (const f of (byParent.get(parent) ?? []).sort((a, b) => a.name.localeCompare(b.name))) {
      out.push({ folder: f, depth });
      walk(f.id, depth + 1);
    }
  };
  walk(null, 0);
  return out;
}

export function FolderSidebar({
  folders,
  selected,
  onSelect,
  onCreate,
  onRename,
  onDelete,
}: {
  folders: Folder[];
  selected: string | null;
  onSelect: (id: string) => void;
  onCreate: (name: string, parentId: string | null) => void;
  onRename: (id: string, name: string) => void;
  onDelete: (id: string) => void;
}) {
  // Inline editing: window.prompt isn't available in every webview.
  const [editing, setEditing] = useState<{ mode: "new" | "rename"; name: string } | null>(null);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!editing || !editing.name.trim()) return;
    if (editing.mode === "new") onCreate(editing.name, selected);
    else if (selected) onRename(selected, editing.name);
    setEditing(null);
  };

  const selectedFolder = folders.find((f) => f.id === selected);

  return (
    <>
      <h3>
        Folders
        <button
          className="link small"
          title={selected ? "New folder inside the selected one" : "New folder"}
          onClick={() => setEditing({ mode: "new", name: "" })}
        >
          + New
        </button>
      </h3>
      {folderTree(folders).map(({ folder, depth }) => (
        <button
          key={folder.id}
          className={`sidebar-item ${selected === folder.id ? "active" : ""}`}
          style={{ paddingLeft: `${0.75 + depth}rem` }}
          onClick={() => onSelect(folder.id)}
        >
          <Icon name="folder" /> {folder.name}
        </button>
      ))}
      {selectedFolder && !editing && (
        <div className="folder-actions">
          <button className="link small" onClick={() => setEditing({ mode: "rename", name: selectedFolder.name })}>
            Rename
          </button>
          <button
            className="link small danger"
            title="Its items and subfolders move up one level"
            onClick={() => onDelete(selectedFolder.id)}
          >
            Delete
          </button>
        </div>
      )}
      {editing && (
        <form className="folder-form" onSubmit={submit}>
          <input
            autoFocus
            placeholder={editing.mode === "new" ? "Folder name" : "New name"}
            value={editing.name}
            onChange={(e) => setEditing({ ...editing, name: e.target.value })}
            onKeyDown={(e) => e.key === "Escape" && setEditing(null)}
          />
        </form>
      )}
    </>
  );
}
