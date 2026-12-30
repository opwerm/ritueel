// A root key that no card holds. The cloud service or ritueel makes it, and the person only looks.
import { Desk, KeyLane } from '../../draw/Desk';
import { DoneLine, H1, Lead } from '../../ui/bits';
import type { StepProps } from '../area';

export function MakeKey({ step, now }: StepProps<'root-make'>) {
  const cloud = step.thing.kind === 'cloud';
  const done = now.phase === 'done';
  return (
    <>
      <div>
        {done ? (
          <>
            <H1>Your root key is made.</H1>
            <DoneLine>{cloud ? 'The key never leaves the service. Only one role can sign with it.' : 'Only your passphrase opens the file.'}</DoneLine>
          </>
        ) : (
          <>
            <H1>{cloud ? 'The cloud service makes your root key.' : 'ritueel makes your root key.'}</H1>
            <Lead>
              {cloud ? 'In your cloud account. The service makes the key itself. You need no card.' : 'In a file on this computer, locked with your passphrase.'}
            </Lead>
          </>
        )}
      </div>
      <Desk where={cloud ? 'Your cloud account' : undefined}>
        <KeyLane thing={step.thing} size="big" say={done ? 'ready' : 'working'} done={done} works={!done} />
      </Desk>
    </>
  );
}
