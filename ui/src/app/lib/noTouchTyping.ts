// A card that is touched while it does not blink types 44 letters and Enter, like a keyboard. While cards blink, and for a
// moment after, the page takes no such key: Enter presses no button, and no letter lands anywhere. Space and Tab stay, so
// that a person without a mouse can still choose.
import { useEffect, useRef } from 'react';

/** How long the page goes on with it after the blink: a second touch can follow the first one. */
export const AFTER = 3_000;

/** Whether the key can be one that a touched card types: a letter or a digit, or Enter. */
export const typedByTouch = (e: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'altKey'>) =>
  !e.ctrlKey && !e.metaKey && !e.altKey && (e.key === 'Enter' || (e.key.length === 1 && e.key !== ' '));

export function useNoTouchTyping(blinking: boolean) {
  const until = useRef(0);
  useEffect(() => {
    if (blinking) until.current = Infinity;
    else if (until.current === Infinity) until.current = Date.now() + AFTER;
  }, [blinking]);
  useEffect(() => {
    const swallow = (e: KeyboardEvent) => {
      if (Date.now() >= until.current || !typedByTouch(e)) return;
      e.preventDefault();
      e.stopPropagation();
    };
    window.addEventListener('keydown', swallow, true);
    return () => window.removeEventListener('keydown', swallow, true);
  }, []);
}
