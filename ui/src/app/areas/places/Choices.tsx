// What a person can change on "This is what you will have", for the GPG key for software.
import { signPlaceOf, twoAccounts } from '../../engine/places';
import type { Place, Want } from '../../engine/types';
import { Check, Hint, Radios } from '../../ui/bits';

const LIVES: Record<Exclude<Place, 'cards'>, string> = { cloud: 'in a cloud key service', file: 'in a locked file' };

export function SoftwareChoices({ want, change }: { want: Want; change: (want: Want) => void }) {
  const sign = signPlaceOf(want);
  return (
    <>
      <Radios
        name="place"
        legend="The main key lives"
        value={want.place}
        options={[
          { value: 'cards', label: 'on two cards' },
          { value: 'cloud', label: LIVES.cloud },
          { value: 'file', label: LIVES.file },
        ]}
        onPick={(place) => change({ ...want, place })}
      />
      {want.place === 'cards' && <Hint>Two root cards of their own. ritueel cannot put these keys on root cards that hold other keys yet.</Hint>}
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
