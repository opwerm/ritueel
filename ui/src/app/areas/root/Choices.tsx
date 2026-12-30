// What a person can change on "This is what you will have", for a certificate root: where the root key lives, and which cards.
import { useView } from '../../engine/context';
import type { View, Want } from '../../engine/types';
import { list } from '../../lib/words';
import { Hint, Radios } from '../../ui/bits';
import { PlaceChoice } from '../first/Choices';

/** The two root cards of another key of the person. They can take the root keys too. */
export const pairIn = ({ changes }: View): string[] | undefined =>
  changes?.keys.find((k) => k.kind === 'top' && k.way !== 'root' && k.place === 'cards' && k.names.length === 2 && k.id.startsWith('me/'))?.names;

export function Choices({ want, change, pair: known }: { want: Want; change: (want: Want) => void; pair?: string[] }) {
  const inChanges = pairIn(useView());
  const pair = known ?? inChanges;
  return (
    <>
      <PlaceChoice want={want} change={change} />
      {want.place === 'cards' && pair && (
        <>
          <Radios
            name="cards"
            legend="Which cards"
            value={want.newCards ? 'new' : 'same'}
            options={[
              { value: 'same', label: `Use ${list(pair)}` },
              { value: 'new', label: 'Use new cards' },
            ]}
            onPick={(cards) => change({ ...want, newCards: cards === 'new' })}
          />
          <Hint>
            For your own things the same two cards are enough. Take new cards when other people also use the cards of this owner. One PIN for all root keys on this card: three wrong tries lock it for
            every owner.
          </Hint>
        </>
      )}
    </>
  );
}
