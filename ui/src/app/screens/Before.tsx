// "Before you start", on the first page of a goal that makes keys: what to have, how long it takes, and what happens to an old
// key. The numbers of the cards and the minutes come with the Preview.
import type { Preview, Want } from '../engine/types';
import { H2 } from '../ui/layout';
import { T } from '../ui/T';

const PINS =
  'A root card has a PIN of 6 to 8 characters. A day-to-day card has a GPG PIN with other rules: 6 characters or more, letters too. The two kinds of keys are kept in two parts of a card, and each part has rules of its own.';

export function Before({ want, preview }: { want: Want; preview: Preview }) {
  const { cards, plan } = preview;
  if (!cards) return null;
  const oldKey = want.way === 'gpg' && want.old && want.oldSaid && want.place !== 'file';
  const lines = [
    cards.now ? `${cards.now} new ${cards.now > 1 ? 'cards' : 'card'} now.` : 'No new card.',
    ...(cards.advised ? [`${cards.advised} with spares. We advise two spare cards: for a rehearsal with test keys, and for the day a card is lost.`] : []),
    `About ${plan.minutes} minutes.`,
    ...(oldKey ? ['Your old key is not copied onto a card. You get a new key with a new fingerprint.', 'Your old key tells everybody that the new one is yours.'] : []),
  ];
  return (
    <div className="mb-4.5 max-w-[62ch] border-2 border-rule bg-paper px-4.5 py-3.5">
      <H2 className="mb-[.3em]">Before you start</H2>
      <ul>
        {lines.map((line) => (
          <li key={line} className="mb-1">
            <T>{line}</T>
          </li>
        ))}
      </ul>
      {want.place === 'cards' && (
        <p className="mt-2 text-small text-dim">
          <T>{PINS}</T>
        </p>
      )}
    </div>
  );
}
