// The cloud account of a root key in the cloud. ritueel makes no account and no role: it shows what it found.
import { useEngine } from '../../engine/context';
import { Actions, Button, H1, Lead, Note } from '../../ui/bits';
import { Fact, Facts } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

export function Account({ now }: StepProps<'root-account'>) {
  const engine = useEngine();
  const account = now.root?.account;
  if (!account) return null;
  return (
    <>
      <H1>Is this the right cloud account?</H1>
      <Facts>
        <Fact name="Account">
          {`${account.name}, `}
          <Mono>{account.number}</Mono>
        </Fact>
        <Fact name="Key service">{account.service}</Fact>
        <Fact name="May make a key">
          <Mono>{account.maker}</Mono>
        </Fact>
        <Fact name="May sign">
          <Mono>{account.signer}</Mono>
        </Fact>
      </Facts>
      {account.proposed ? (
        <Lead>You are signed in to it on this computer. Nothing else should run in it.</Lead>
      ) : (
        <Note>Use it only if nothing else runs in it. ritueel cannot see that.</Note>
      )}
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'root-account', answer: 'yes' })}>
          Yes, go on
        </Button>
        <Button onClick={() => void engine.act({ do: 'root-account', answer: 'show-another' })}>Show another account</Button>
      </Actions>
    </>
  );
}
