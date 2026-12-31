import { useOutfit } from '../../engine/context';
import type { Goal } from '../../engine/types';
import { PASSPHRASE_APART } from '../../lib/words';
import { H1, Lead, Quiet } from '../../ui/bits';
import type { StepProps } from '../area';

/** What the passphrase locks, and what is not possible without it. */
function words({ way, place }: Goal): { locks: string; without: string } {
  if (way === 'root') {
    return {
      locks: place === 'file' ? 'your root key' : place === 'cloud' ? 'what it knows about your root' : 'the secret of each card',
      without: 'sign an intermediate or renew your root later',
    };
  }
  return {
    locks: `${place === 'file' ? 'your main key, ' : ''}the secret of each card${way === 'gpg' ? ' and the backup of your mail key' : ''}`,
    without: way === 'software' ? 'add a signing key or change a key later' : 'add a card or change a key later',
  };
}

export function Passphrase({ goal, now }: StepProps<'passphrase'>) {
  const { Question } = useOutfit();
  const { locks, without } = words(goal);
  return (
    <>
      <H1>Choose one passphrase.</H1>
      <Lead>{`It locks what ritueel keeps on this computer: ${locks}. Without it you cannot ${without}. Write it on paper.`}</Lead>
      {now.ask && <Question ask={now.ask} go="Continue" />}
      {/* Under the form: the button stays in the window. */}
      {goal.place === 'cards' && <Quiet>{PASSPHRASE_APART}</Quiet>}
    </>
  );
}
