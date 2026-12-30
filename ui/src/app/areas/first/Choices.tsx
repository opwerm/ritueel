// What a person can change on "This is what you will have", for the own GPG key.
import type { Place, Want } from '../../engine/types';
import { Check, Radios } from '../../ui/bits';
import { WAY_WORDS } from '../../lib/words';

const PLACES: { value: Place; label: string }[] = [
  { value: 'cards', label: 'on two cards' },
  { value: 'cloud', label: 'in a cloud key service' },
  { value: 'file', label: 'in a locked file' },
];

export function PlaceChoice({ want, change }: { want: Want; change: (want: Want) => void }) {
  return <Radios name="place" legend={`The ${WAY_WORDS[want.way].key} lives`} value={want.place} options={PLACES} onPick={(place) => change({ ...want, place })} />;
}

export function Choices({ want, change }: { want: Want; change: (want: Want) => void }) {
  return (
    <>
      <PlaceChoice want={want} change={change} />
      <Radios
        inline
        name="days"
        legend="Day-to-day cards"
        value={String(want.days)}
        options={[
          { value: '1', label: 'one' },
          { value: '2', label: 'two' },
          { value: '3', label: 'three' },
        ]}
        onPick={(days) => change({ ...want, days: Number(days) })}
      />
      <Radios<'yes' | 'no' | ''>
        inline
        name="old"
        legend="Do you have a GPG key already?"
        value={!want.oldSaid ? '' : want.old ? 'yes' : 'no'}
        options={[
          { value: 'yes', label: 'I have one' },
          { value: 'no', label: 'I have none' },
        ]}
        onPick={(old) => change({ ...want, old: old === 'yes', oldSaid: true })}
      />
      <Check checked={want.cloudSign} onChange={(cloudSign) => change({ ...want, cloudSign })} more="It signs only. Login and mail stay on your card.">
        Also a signing key in the cloud
      </Check>
    </>
  );
}
