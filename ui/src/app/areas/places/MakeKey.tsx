// A step that ritueel or the cloud service does by itself: a key is made in the cloud or in a locked file, or the main key
// signs for a signing key without a card. The person only looks, and the goal goes on.
import { Desk, KeyLane } from '../../draw/Desk';
import { useOutfit } from '../../engine/context';
import { DoneLine, H1, Lead } from '../../ui/bits';
import type { StepProps } from '../area';

type Step = StepProps<'make-key'>['step'];
interface Words {
  title: string;
  lead: string;
  done: string;
  after: string;
}

const CLOUD = 'In your cloud account. The service makes the key itself.';
const FILE = 'In a file on this computer, locked with your passphrase.';
const OPENS = 'Only your passphrase opens the file.';

function wordsOf({ which, thing, binds = '', signer }: Step): Words {
  const cloud = thing.kind === 'cloud';
  switch (which) {
    case 'main':
      return cloud
        ? { title: 'The cloud service makes your main key.', lead: `${CLOUD} You need no card.`, done: 'Your main key is made.', after: 'The key never leaves the service. Only one role can sign with it.' }
        : { title: 'ritueel makes your main key.', lead: FILE, done: 'Your main key is made.', after: OPENS };
    case 'old':
      return { title: 'ritueel locks your main key.', lead: FILE, done: 'Your main key is locked.', after: OPENS };
    case 'sign':
      return cloud
        ? {
            title: `The cloud service makes ${thing.name}.`,
            lead: `${CLOUD} No card and no touch.`,
            done: `${thing.name} is made.`,
            after: `The key never leaves the service. Only the role ${signer ?? ''} can sign with it.`,
          }
        : { title: `ritueel makes ${thing.name}.`, lead: FILE, done: `${thing.name} is made.`, after: OPENS };
    case 'bind':
      return {
        title: `Your main key signs for ${binds}.`,
        lead: 'ritueel does this by itself. You need no card.',
        done: `Your main key has signed for ${binds}.`,
        after: `Whoever trusts your main key can trust ${binds}.`,
      };
  }
}

export function MakeKey({ step, now }: StepProps<'make-key'>) {
  const { Question } = useOutfit();
  const { title, lead, done, after } = wordsOf(step);
  const ready = now.phase === 'done';
  const bind = step.which === 'bind';
  // Only after a stop: ritueel forgot the passphrase of the old key, and cannot lock the key without it.
  const waits = !!now.ask;
  const say = waits ? 'not locked yet' : ready ? (bind ? 'has signed' : 'ready') : bind ? 'signing' : 'working';
  return (
    <>
      <div>
        <H1>{ready ? done : title}</H1>
        {ready ? <DoneLine>{after}</DoneLine> : <Lead>{waits ? 'ritueel does not keep the passphrase of your old key. Type it again.' : lead}</Lead>}
        {now.ask && <Question ask={now.ask} go="Begin" />}
      </div>
      <Desk where={step.thing.kind === 'cloud' ? 'Your cloud account' : 'Your computer'}>
        <KeyLane thing={step.thing} size="big" say={say} done={ready} works={!ready && !waits} />
      </Desk>
    </>
  );
}
