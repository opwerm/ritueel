// "Back" names the page that it goes to.
import { useView } from '../engine/context';
import type { View } from '../engine/types';
import { parse } from '../lib/route';
import { GoTo } from '../ui/bits';

export function backWords(view: View, address: string): string {
  const route = parse(address);
  if (route.page === 'keys' || route.page === 'look') return 'Back to your keys';
  if (route.page === 'cards') return 'Back to your cards';
  if (route.page === 'result') return 'Back to what you will have';
  if (route.page !== 'area') return 'Back';
  const [first, second] = route.rest;
  if (route.name === 'card') {
    const card = view.cards.find((c) => c.id === first)?.name;
    return card ? `Back to ${card}` : 'Back to your cards';
  }
  if (route.name === 'key') {
    const key = view.changes?.keys.find((k) => k.id === `${first}/${second}`);
    // A key with no name of its own and more than one card is "the key".
    const name = key && (key.title || (key.names.length === 1 ? key.names[0] : ''));
    return name ? `Back to ${name}` : 'Back to the key';
  }
  if (route.name === 'files') return 'Back to files and settings';
  return 'Back';
}

export const BackTo = ({ to }: { to: string }) => <GoTo to={to}>{backWords(useView(), to)}</GoTo>;
