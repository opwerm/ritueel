// Saving the files that can end a key, in two places.
import { useEngine } from '../../engine/context';
import type { Goal } from '../../engine/types';
import { WAY_WORDS } from '../../lib/words';
import { Actions, Button, DoneLine, H1, Hint, Lead } from '../../ui/bits';
import { PlaceList, PlaceRow } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

function why({ way, place }: Goal, isNew?: boolean): string {
  if (isNew) {
    return place === 'file'
      ? `Now your new ${WAY_WORDS[way].key} is only on this computer. ritueel saves the locked file in your two places, with the file that can end it if somebody else gets it.`
      : 'A new key needs a new file that can end it when it is lost or stolen. ritueel saves one for each new key in your two places, beside the files of the old key.';
  }
  if (place === 'file') {
    return 'Now it is only on this computer. ritueel saves the locked file in two places, with the file that can end the key if somebody else gets it.';
  }
  const { key } = WAY_WORDS[way];
  const gpg = way === 'root' ? '' : ' GPG calls it a revocation certificate.';
  const away = place === 'cloud' && way === 'root' ? 'this computer' : 'the cards';
  return `Such a file ends a ${key} when it is lost or stolen.${gpg} ritueel saves one file for each ${key}, and a backup of what it keeps on this computer, in two places. Keep these places away from ${away}.`;
}

export function Files({ step, goal, now }: StepProps<'files'>) {
  const engine = useEngine();
  if (now.phase === 'done') {
    return (
      <>
        <H1>Saved in both places.</H1>
        <DoneLine>ritueel read both copies back. They are right.</DoneLine>
      </>
    );
  }
  return (
    <>
      <H1>{`${step.title}.`}</H1>
      <Lead>{why(goal, step.isNew)}</Lead>
      <PlaceList>
        {(now.places ?? []).map((place, i) => (
          <PlaceRow
            key={i}
            name={`Place ${i + 1}`}
            button={
              <Button small aria-label={`Change place ${i + 1}`} onClick={() => void engine.act({ do: 'change-place', at: i })}>
                Change
              </Button>
            }
          >
            <Mono>{place}</Mono>
          </PlaceRow>
        ))}
      </PlaceList>
      <Hint>ritueel sees two USB sticks and proposes them.</Hint>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'save-files' })}>
          Save in both places
        </Button>
      </Actions>
    </>
  );
}
