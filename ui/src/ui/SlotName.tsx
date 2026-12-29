import { Store } from '../gen/ritueel/local/v1alpha1/common_pb';
import { CAPS } from '../lib/caps';
import { OPENPGP_SLOT_WORD } from '../lib/words';
import { T } from './T';

/** A slot in words, for a reader who does not know the short names of a card: "slot 83", "signing key". */
export function SlotName({ store, slot }: { store: Store; slot: string }) {
  const word = store === Store.OPENPGP_CARD && Object.hasOwn(OPENPGP_SLOT_WORD, slot) ? OPENPGP_SLOT_WORD[slot] : undefined;
  if (word) return <>{word}</>;
  return (
    <>
      slot <T cap={CAPS['Place.slot']}>{slot}</T>
    </>
  );
}
