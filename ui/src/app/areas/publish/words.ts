// The sentences around what a plan sends: before the yes, and after the send.
import type { PublishFacts, PublishServer, Sends } from '../../engine/publish';
import { list, WAY_WORDS } from '../../lib/words';

/** A server that lacks something, and can get it. */
export const isDue = ({ ticked }: PublishServer) => ticked !== undefined;

export const readyWords = (noCopy?: boolean) => `Your public key is ready: ${noCopy ? 'save it' : 'save or copy it'} here.`;

const HOLDS = ['ok', 'mail', 'more'];

/** "1 of 2 servers has it.", when one server shows the key and another lacks it. */
export function countOf(servers: PublishServer[]): string | undefined {
  const has = servers.filter((s) => HOLDS.includes(s.which)).length;
  if (!has || has === servers.length || servers.some((s) => s.which === 'looking')) return undefined;
  return `${has} of ${servers.length} servers ${has === 1 ? 'has' : 'have'} it.`;
}

export function headOf({ which, names, lost }: Sends, done: boolean, noCopy?: boolean): { title: string; lead: string } {
  const of = lost?.owner ? ` of ${lost.owner}` : '';
  const day = list(names);
  const title = {
    first: ['Publish your new keys?', 'Your keys are published.'],
    'new-main': ['Publish your new main key?', 'Your new main key is published.'],
    'new-day': [`Publish the keys of ${day}?`, `The keys of ${day} are published.`],
    'lost-card': [`Publish what changed${of}?`, `The changes${of} are published.`],
    changed: ['Publish what changed?', 'The changes are published.'],
    'found-keys': ['Publish what changed?', 'The changes are published.'],
  }[which][done ? 1 : 0];
  if (!done) return { title: title ?? '', lead: which === 'first' ? 'This is the only step that you cannot take back.' : 'You cannot take this back.' };
  const found = which === 'lost-card' || which === 'changed' || which === 'found-keys' ? 'Whoever fetches the public key again sees them.' : `Everybody can find ${which === 'new-main' ? 'it' : 'them'} now.`;
  return { title: title ?? '', lead: `${found} ${readyWords(noCopy)}` };
}

/** "The public keys of root-a and day-a." What a person says yes to, in full. A standby key is not among it. */
export function whatIsSent({ which, main, names, oldSigns, lost, gone }: Sends): string {
  const lines: string[] = [];
  if (lost) {
    lines.push(
      lost.took
        ? `the end of the main key on ${lost.card}, and the public key of ${main} as your published main key.`
        : `the end of the standby main key on ${lost.card}. Your published main key stays on ${main}.`,
    );
    lines.push(`The new standby key on ${lost.standby} is not sent: others do not need it before it takes over.`);
    if (lost.days.length) lines.push(`The keys of ${list(lost.days)} go there too. The keys of ${list(lost.ended)} are ended with the main key that signed for them.`);
  } else if (which === 'changed' && gone) lines.push(`your public key, which now says that the keys of ${gone} are ended${names.length ? `, and has the new keys of ${list(names)}` : ''}.`);
  else if (which === 'changed') lines.push('your public key, with the new last days of your keys.');
  else if (which === 'found-keys') lines.push('your public key, with what you decided about your older keys.');
  else lines.push(`the public keys of ${list(names)}.`);
  if (oldSigns) {
    lines.push(
      which === 'new-main'
        ? 'Your old main key says in public that the new one is yours. Both are valid until you end the old one.'
        : 'Your old key says in public that the new keys are yours. It stays valid until you end it.',
    );
  }
  lines.push('Later you can end a key, but what is sent stays on the servers.');
  return lines.join(' ');
}

export const kickerOf = ({ way, owner }: PublishFacts) => (owner ? `${owner}: ${WAY_WORDS[way].whole}` : WAY_WORDS[way].title);

/** The heading of the page when it is opened from a key. */
export function titleOf({ servers }: PublishFacts): string {
  const due = servers.filter(isDue);
  if (due.length) return due.every((s) => !s.lines.length) ? 'Publish your public key?' : 'Publish what changed?';
  // "published" is said of every server, or not at all.
  return countOf(servers) ?? (servers.some((s) => s.which === 'ok' || s.which === 'mail') ? 'Your public key is published.' : 'Your public key.');
}
