// The keys that a touched card types are kept from the page: see noTouchTyping.ts.
import { describe, expect, it } from 'vitest';
import { typedByTouch } from './noTouchTyping';

const key = (key: string, more: Partial<KeyboardEvent> = {}) => typedByTouch({ key, ctrlKey: false, metaKey: false, altKey: false, ...more });

describe('what a touched card types', () => {
  it('is its letters and Enter, which the page takes neither as a click nor as a name or a PIN', () => {
    for (const typed of ['c', 'b', 'd', 'v', 'V', 'Enter']) expect(key(typed), typed).toBe(true);
  });

  it('leaves the keys of a person without a mouse', () => {
    for (const own of [' ', 'Tab', 'Escape', 'ArrowDown']) expect(key(own), own).toBe(false);
    expect(key('r', { ctrlKey: true })).toBe(false);
  });
});
