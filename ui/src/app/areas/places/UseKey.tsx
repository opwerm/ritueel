// After a signing key is made: what the person's own workflow needs. ritueel does not write the workflow and does not run it.
// The page is text only: nothing is copied outside the page of the finished public key.
import { useEngine } from '../../engine/context';
import { Actions, Button, H1, Hint, Lead } from '../../ui/bits';
import { PlaceList, PlaceRow } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

export function UseKey({ step, goal, now }: StepProps<'use-key'>) {
  const engine = useEngine();
  const { use } = now;
  if (!use) return null;
  const { name, kind } = step.key;
  const own = goal.way === 'gpg';
  const signs = own ? `${name} signs, and nothing else: no login, no mail.` : `${name} signs the list of checksums of a release, and nothing else.`;
  return (
    <>
      <H1>{`Use ${name} in your ${own ? 'workflow' : 'release'}.`}</H1>
      <Lead>
        {`ritueel made the key, and your main key signed for it. The ${own ? 'workflow' : 'release workflow'} itself is yours: ritueel does not write it and does not run it. This is what it needs.`}
      </Lead>
      <PlaceList wide>
        <PlaceRow name={kind === 'cloud' ? 'Address of the key' : kind === 'card' ? 'The key' : 'The locked file'}>
          {kind === 'card' ? `the card ${name}, plugged in where ${own ? 'you sign' : 'the release is made'}` : <Mono>{use.at}</Mono>}
        </PlaceRow>
        <PlaceRow name="Signing program">comes with the build of this step</PlaceRow>
        <PlaceRow name="Public key file">
          <Mono>{use.publicKey}</Mono>, on the page of your public key
        </PlaceRow>
      </PlaceList>
      <Hint>{`${signs}${kind === 'cloud' ? ' It signs without a person, only for the workflow that you allowed.' : ''}`}</Hint>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'use-read' })}>
          Continue
        </Button>
      </Actions>
    </>
  );
}
