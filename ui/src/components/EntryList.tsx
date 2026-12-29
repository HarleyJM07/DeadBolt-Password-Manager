import { useState, type KeyboardEvent } from "react";
import type { EntrySummary, EntryType } from "../types";
import { Icon, TYPE_ICON } from "./Icon";

const TYPE_NAME: Record<EntryType, string> = { login: "Login", card: "Card", identity: "Identity" };

/**
 * One Tab stop however long the list is: arrow keys, Home and End move
 * between items, Enter or Space opens one.
 */
export default function EntryList({
  entries,
  selected,
  onOpen,
}: {
  entries: EntrySummary[];
  selected: string | null;
  onOpen: (id: string) => void;
}) {
  const [current, setCurrent] = useState<string | null>(null);
  if (entries.length === 0) return <p className="empty muted">Nothing here.</p>;

  const has = (id: string | null) => entries.some((e) => e.id === id);
  const tabStop = has(current) ? current : has(selected) ? selected : entries[0].id;

  const onKeyDown = (e: KeyboardEvent<HTMLLIElement>, id: string) => {
    const item = e.currentTarget;
    const list = item.parentElement!;
    const target = {
      ArrowDown: item.nextElementSibling,
      ArrowUp: item.previousElementSibling,
      Home: list.firstElementChild,
      End: list.lastElementChild,
    }[e.key];
    if (target !== undefined) (target as HTMLElement | null)?.focus();
    else if (e.key === "Enter" || e.key === " ") onOpen(id);
    else return;
    e.preventDefault();
  };

  return (
    <ul role="listbox" aria-label="Items">
      {entries.map((e) => (
        <li
          key={e.id}
          role="option"
          data-entry={e.id}
          aria-selected={e.id === selected}
          tabIndex={e.id === tabStop ? 0 : -1}
          className={e.id === selected ? "selected" : ""}
          onClick={() => onOpen(e.id)}
          onFocus={() => setCurrent(e.id)}
          onKeyDown={(event) => onKeyDown(event, e.id)}
        >
          <span className="type-icon">
            <Icon name={TYPE_ICON[e.entryType]} title={TYPE_NAME[e.entryType]} />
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
    </ul>
  );
}
