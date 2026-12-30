// The files that can end a key, in two places. ritueel writes the first copy while it makes the keys, so it asks for the two
// places before that (EndPlaces), and saves the second copy at the end (Files). A key in a locked file goes to both at once.
import { useEngine } from '../../engine/context';
import type { Goal } from '../../engine/types';
import { WAY_WORDS } from '../../lib/words';
import { Actions, Button, DoneLine, H1, Hint, Lead } from '../../ui/bits';
import { PlaceList, PlaceRow } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

/** The two places. `first`: the first copy is there, so its place is fixed. */
function Places({ places = [], first }: { places?: string[]; first?: boolean }) {
  const engine = useEngine();
  const change = (i: number) => (
    <Button small aria-label={`Change place ${i + 1}`} onClick={() => void engine.act({ do: 'change-place', at: i })}>
      Change
    </Button>
  );
  return (
    <PlaceList>
      {places.map((place, i) => {
        const there = first && i === 0;
        return (
          <PlaceRow key={i} name={`Place ${i + 1}`} button={there ? undefined : change(i)}>
            <Mono>{place}</Mono>
            {there && '. The first copy is there.'}
          </PlaceRow>
        );
      })}
    </PlaceList>
  );
}

const SEES = 'ritueel sees two USB sticks and proposes them.';

export function EndPlaces({ step, goal, now }: StepProps<'end-places'>) {
  const engine = useEngine();
  const { way, place } = goal;
  const { key } = WAY_WORDS[way];
  const gpg = way === 'root' ? '' : ' GPG calls it a revocation certificate.';
  const away = place === 'cloud' && way === 'root' ? 'this computer' : 'the cards';
  return (
    <>
      <H1>Choose two places for files.</H1>
      <Lead>{`With each ${step.isNew ? `new ${key}` : key} ritueel makes a file that can end it when it is lost or stolen.${gpg}`}</Lead>
      <Lead>
        {`ritueel writes the first copy while it makes the key, so it asks for the places now. ${step.isNew ? 'Take the two places that hold the files of the old key.' : `Keep these places away from ${away}.`}`}
      </Lead>
      <Places places={now.places} />
      <Hint>{SEES}</Hint>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'places-chosen' })}>
          Use these two places
        </Button>
      </Actions>
    </>
  );
}

function why({ way }: Goal, { second, isNew }: StepProps<'files'>['step']): string {
  const { key } = WAY_WORDS[way];
  if (second && isNew) return 'ritueel wrote the first copy while it made the new key. Now it saves the second copy in your other place, beside the files of the old key.';
  if (second) {
    return `ritueel wrote the first copy while it made your ${key}. Now it saves the second copy in your other place. Each place then has one file for each ${key}, and a backup of what ritueel keeps on this computer.`;
  }
  return isNew
    ? `Now your new ${key} is only on this computer. ritueel saves the locked file in your two places, with the file that can end it if somebody else gets it.`
    : 'Now it is only on this computer. ritueel saves the locked file in two places, with the file that can end the key if somebody else gets it.';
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
      <Lead>{why(goal, step)}</Lead>
      <Places places={now.places} first={step.second} />
      {!step.second && <Hint>{SEES}</Hint>}
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'save-files' })}>
          {step.second ? 'Save the second copy' : 'Save in both places'}
        </Button>
      </Actions>
    </>
  );
}
