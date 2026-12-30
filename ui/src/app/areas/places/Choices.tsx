// What a person can change on "This is what you will have", for the GPG key for software.
import { useView } from '../../engine/context';
import { signPlaceOf, twoAccounts } from '../../engine/places';
import type { Place, Want } from '../../engine/types';
import { list } from '../../lib/words';
import { Check, Radios } from '../../ui/bits';

const LIVES: Record<Exclude<Place, 'cards'>, string> = { cloud: 'in a cloud key service', file: 'in a locked file' };

export function SoftwareChoices({ want, change }: { want: Want; change: (want: Want) => void }) {
  const { cards } = useView();
  /** Root cards that exist can take the new keys too. */
  const there = cards.filter((c) => c.name && c.role === 'root').map((c) => c.name).slice(0, 2);
  const pair = there.length === 2;
  const sign = signPlaceOf(want);
  return (
    <>
      <Radios
        name="place"
        legend="The main key lives"
        value={want.place}
        options={[
          { value: 'cards', label: pair && !want.newCards ? 'on my two root cards' : 'on two cards' },
          { value: 'cloud', label: LIVES.cloud },
          { value: 'file', label: LIVES.file },
        ]}
        onPick={(place) => change({ ...want, place })}
      />
      {want.place === 'cards' && pair && (
        <Radios
          name="pair"
          legend="Which cards"
          value={want.newCards ? 'new' : 'there'}
          options={[
            { value: 'there', label: `Use ${list(there)}` },
            { value: 'new', label: 'Use new cards' },
          ]}
          onPick={(which) => change({ ...want, newCards: which === 'new' })}
        >
          <p className="hint">
            For your own things the same two cards are enough. A root card has one PIN for all root and main keys on it. Take new cards when other people also use these cards.
          </p>
        </Radios>
      )}
      <Radios
        name="sign-place"
        legend="The signing key lives"
        value={sign}
        options={[
          { value: 'cloud', label: LIVES.cloud },
          { value: 'cards', label: 'on a card' },
          { value: 'file', label: LIVES.file },
        ]}
        onPick={(signPlace) => change({ ...want, signPlace })}
      />
      {want.place === 'cloud' && sign === 'cloud' && (
        <Check
          checked={twoAccounts(want)}
          onChange={(two) => change({ ...want, sharedAccount: !two })}
          more="Recommended. Without it both keys are in one account, each with its own role."
        >
          The signing key has a cloud account of its own
        </Check>
      )}
    </>
  );
}
