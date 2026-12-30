// Where the focus goes and what a screen reader hears when the page changes.
//
//  - Another page or another step: to the top, and the focus on the heading.
//  - The same step in another phase, because a card came or went: the focus on the first field, if there is one. Else it
//    stays where it is, and goes to the heading when its element is gone. It is never lost at the top of the page.
//  - Everything else, such as an error at a field or one more touch: the focus stays.
// After each change the heading and the notes are read out, once.
import { useEffect, useRef, type RefObject } from 'react';

export function useFocusRules(main: RefObject<HTMLElement | null>, live: RefObject<HTMLElement | null>, page: string, phase: string): void {
  const last = useRef({ page, phase });
  const said = useRef('');

  useEffect(() => {
    const at = main.current;
    if (!at) return;
    const was = last.current;
    last.current = { page, phase };
    const heading = at.querySelector<HTMLElement>('h1');
    if (was.page !== page) {
      window.scrollTo(0, 0);
      heading?.focus({ preventScroll: true });
    } else if (was.phase !== phase) {
      const field = at.querySelector<HTMLElement>('[data-step] input:not([type=checkbox]):not([type=radio])');
      if (field) field.focus({ preventScroll: true });
      else if (!at.contains(document.activeElement)) heading?.focus({ preventScroll: true });
    }
  }, [main, page, phase]);

  // After every drawing: the text is compared, so nothing is read out twice.
  useEffect(() => {
    const at = main.current;
    if (!at || !live.current) return;
    const text = [at.querySelector('h1'), ...at.querySelectorAll('[data-say]')].map((e) => e?.textContent ?? '').join(' ');
    if (text === said.current) return;
    said.current = text;
    live.current.textContent = text;
  });
}
