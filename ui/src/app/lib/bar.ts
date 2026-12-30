// A strip at the foot of the window can take more than one line. What stands above it keeps clear of it (--bar, ui/bits.tsx).
import { useEffect, useRef, type RefObject } from 'react';

export function useBarHeight<E extends HTMLElement>(): RefObject<E | null> {
  const strip = useRef<E>(null);
  useEffect(() => {
    const { current } = strip;
    if (!current) return;
    const watch = new ResizeObserver(() => document.documentElement.style.setProperty('--bar', `${current.offsetHeight}px`));
    watch.observe(current);
    return () => watch.disconnect();
  }, []);
  return strip;
}
