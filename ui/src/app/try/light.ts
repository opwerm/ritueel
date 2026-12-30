// Light or dark. public/scheme.js sets it before the first paint, from the same key. It is the one thing that is stored.
const KEY = 'ritueel-mode';

export function swapLight(): void {
  const root = document.documentElement;
  const dark = !root.hasAttribute('data-dark');
  root.removeAttribute(dark ? 'data-light' : 'data-dark');
  root.setAttribute(dark ? 'data-dark' : 'data-light', '');
  try {
    window.localStorage.setItem(KEY, dark ? 'dark' : 'light');
  } catch {
    // Without storage the choice lasts until the page is closed.
  }
}
