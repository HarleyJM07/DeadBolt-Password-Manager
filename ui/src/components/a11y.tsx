// Shared pieces for keyboard and screen-reader support.

import { useEffect, useId, useRef, useState, type ReactNode } from "react";

/** As a `ref`: focuses the element when it appears. */
export const focusOnMount = (el: HTMLElement | null) => el?.focus();

/**
 * For a button that opens something in its own place: focuses `closed` when
 * `open` goes back to false, so the keyboard position isn't lost with the
 * removed content. The opened content focuses itself.
 */
export function useReturnFocus(open: boolean) {
  const closed = useRef<HTMLButtonElement>(null);
  const was = useRef(open);
  useEffect(() => {
    if (was.current && !open) closed.current?.focus();
    was.current = open;
  }, [open]);
  return closed;
}

/** Input attributes tying it to the message with this id, while there is one. */
export const invalid = (is: boolean, messageId: string) =>
  is ? { "aria-invalid": true, "aria-describedby": messageId } : {};

/** A form row holding several controls or a button, rather than one input. */
export function GroupRow({ label, children }: { label: string; children: ReactNode }) {
  const id = useId();
  return (
    <div className="form-row">
      <span className="row-label" id={id}>
        {label}
      </span>
      <div role="group" aria-labelledby={id}>
        {children}
      </div>
    </div>
  );
}

/** A button for something that can't be undone: asks first, in place. */
export function ConfirmButton({
  label,
  question,
  confirmLabel,
  className,
  disabled,
  onConfirm,
}: {
  label: string;
  question: string;
  confirmLabel: string;
  className?: string;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  const button = useReturnFocus(asking);
  const id = useId();
  if (!asking) {
    return (
      <button type="button" className={className} disabled={disabled} ref={button} onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  }
  return (
    <>
      <span className="small" id={id}>
        {question}
      </span>
      <button
        type="button"
        className="danger"
        aria-describedby={id}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
      </button>
      {/* Focused first, so a second Enter doesn't confirm. */}
      <button type="button" ref={focusOnMount} aria-describedby={id} onClick={() => setAsking(false)}>
        Keep
      </button>
    </>
  );
}
