// The two switches of a guide of a goal. A page marks its parts with `data-place` and `data-way`
// and says where the switches stand with an empty `data-switches` element
// (docs/contributing/pages.md, "Guides of a goal"). Without this script every part shows, one below
// the other. On paper too: the class that hides a part works on a screen only (styles/site.css).
// Starlight's own tabs are not used: without a script they show the first panel only, and they do
// not put the choice in the address.
import { SWITCHES, WAY_KEY, addressWith, choose } from '../../lib/switches.mjs';

const OFF = 'switch-off';
const root = document.querySelector<HTMLElement>('.sl-markdown-content');
const slot = root?.querySelector<HTMLElement>('[data-switches]');

// The browser may refuse to keep anything; the switch still works on the page.
const kept = (): string | null => {
  try {
    return localStorage.getItem(WAY_KEY);
  } catch {
    return null;
  }
};
const keep = (value: string): void => {
  try {
    localStorage.setItem(WAY_KEY, value);
  } catch {
    // Nothing to do: the choice lasts for this page.
  }
};

function start(content: HTMLElement, at: HTMLElement): void {
  const parts = (name: string) => [...content.querySelectorAll<HTMLElement>(`[data-${name}]`)];
  // A part may belong to more than one value: data-place="cards file".
  const belongs = (part: HTMLElement, name: string, value: string) => (part.getAttribute(`data-${name}`) ?? '').split(' ').includes(value);
  const state = new Map<string, string>();

  // "On this page" lists only what is shown.
  const toc = () => {
    for (const link of document.querySelectorAll<HTMLAnchorElement>('starlight-toc a, mobile-starlight-toc a')) {
      const target = document.getElementById(decodeURIComponent(link.hash.slice(1)));
      const item = link.closest('li');
      if (item) item.hidden = !!target?.closest(`.${OFF}`);
    }
  };

  const show = (name: string, value: string) => {
    state.set(name, value);
    for (const part of parts(name)) part.classList.toggle(OFF, !belongs(part, name, value));
    const radio = at.querySelector<HTMLInputElement>(`input[name="switch-${name}"][value="${value}"]`);
    if (radio) radio.checked = true;
    toc();
  };

  for (const { name, legend, choices } of SWITCHES) {
    const present = choices.filter(([value]) => parts(name).some((p) => belongs(p, name, value)));
    if (present.length < 2) continue;
    const set = document.createElement('fieldset');
    const title = document.createElement('legend');
    title.textContent = legend;
    set.append(title);
    for (const [value, words] of present) {
      const label = document.createElement('label');
      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = `switch-${name}`;
      radio.value = value;
      radio.addEventListener('change', () => {
        show(name, value);
        if (name === 'way') keep(value);
        else history.replaceState(history.state, '', addressWith(location.href, value));
      });
      label.append(radio, ` ${words}`);
      set.append(label);
    }
    at.append(set);
    const asked = name === 'way' ? kept() : new URL(location.href).searchParams.get('place');
    show(name, choose(present.map(([value]) => value), asked));
  }

  // A link to a heading inside a part that is not shown opens that part.
  const reveal = () => {
    const target = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) return;
    let changed = false;
    for (const name of state.keys()) {
      const part = target.closest<HTMLElement>(`[data-${name}].${OFF}`);
      const value = part?.getAttribute(`data-${name}`)?.split(' ')[0];
      if (value) {
        show(name, value);
        // The address names the place that shows. The way a reader chose stays as they kept it.
        if (name === 'place') history.replaceState(history.state, '', addressWith(location.href, value));
        changed = true;
      }
    }
    if (changed) target.scrollIntoView();
  };
  addEventListener('hashchange', reveal);
  reveal();
}

if (root && slot) start(root, slot);
