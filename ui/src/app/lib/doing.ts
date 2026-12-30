// The goal that a page is about, and the one thing that it is about: "A card is lost or stolen · day-a". It stands above the
// headline and in the bar. The titles are those of the list of goals (internal/guide), as the View gives it.
import type { View } from '../engine/types';
import type { Route } from './route';

const withThing = (title: string | undefined, thing?: string): string | undefined => title && (thing ? `${title} · ${thing}` : title);

export function doingOf(view: View, route: Route): string | undefined {
  if (route.page !== 'area') return undefined;
  const { name, rest } = route;
  const title = (id: string) => view.goals?.find((goal) => goal.id === id)?.title;
  if (name === 'card') {
    const [id, page] = rest;
    const card = view.cards.find((c) => c.id === id)?.name;
    if (page === 'lost') return withThing(title('lost-card'), card);
    return page === 'up' ? withThing('Bring it up to date', card) : undefined;
  }
  if (name === 'key') {
    const [owner, tile, page] = rest;
    const key = view.changes?.keys.find((k) => k.id === `${owner}/${tile}`);
    const thing = key && (key.title || key.names.join(' and '));
    if (page === 'renew') return withThing(title('renew'), thing);
    if (page === 'new') return withThing(title('replace'), thing);
    if (page === 'end' || page === 'day') return withThing(title('end'), thing);
    return page === 'stolen' ? withThing('It was stolen', thing) : undefined;
  }
  if (name === 'add') return title('add-card');
  if (name === 'sign') return title('sign-intermediate');
  if (name === 'publish') return title('publish');
  return name === 'practise' ? title('practise') : undefined;
}
