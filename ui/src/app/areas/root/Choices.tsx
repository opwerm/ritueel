// What a person can change on "This is what you will have", for a certificate root: where the root key lives, and which cards.
import { useView } from '../../engine/context';
import type { View, Want } from '../../engine/types';
import { list } from '../../lib/words';
import { Radios } from '../../ui/bits';
import { PlaceChoice } from '../first/Choices';

/** The two root cards of another key of the same owner. They can take the root keys too. */
export function pairIn({ owners }: View): string[] | undefined {
  const tiles = owners.flatMap((o) => o.groups.filter((g) => g.way !== 'root').flatMap((g) => g.tiles));
  return tiles.map((tile) => tile.things.filter((t) => t.kind === 'card' && t.role === 'root').map((t) => t.name)).find((names) => names.length === 2);
}

export function Choices({ want, change }: { want: Want; change: (want: Want) => void }) {
  const pair = pairIn(useView());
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
          <p className="hint">
            For your own things the same two cards are enough. Take new cards when other people also use the cards of this owner. One PIN for all root keys on this card: three wrong tries lock it for
            every owner.
          </p>
        </>
      )}
    </>
  );
}
