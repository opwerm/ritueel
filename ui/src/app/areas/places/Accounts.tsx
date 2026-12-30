// The two pages that show a cloud account before a key is made in it. ritueel makes no account and no role, and it never reads
// the rules of a role: it shows the names that it found, and the person looks and says yes.
import { useEngine } from '../../engine/context';
import type { CloudAccount as Account } from '../../engine/places';
import { Actions, Button, H1, Lead, Note } from '../../ui/bits';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

const Named = ({ account }: { account: Account }) => (
  <>
    <dt>Account</dt>
    <dd>
      <T>{`${account.name}, `}</T>
      <span className="nw">
        <Mono>{account.number}</Mono>
      </span>
      {account.withMain && ', the account of your main key'}
    </dd>
  </>
);

export function CloudAccount({ now }: StepProps<'cloud-account'>) {
  const engine = useEngine();
  const { account } = now;
  if (!account) return null;
  return (
    <>
      <H1>Is this the right cloud account?</H1>
      <dl className="facts">
        <Named account={account} />
        <dt>Key service</dt>
        <dd>
          <T>{account.service}</T>
        </dd>
        <dt>May make a key</dt>
        <dd>
          <Mono>{account.makes}</Mono>
        </dd>
        <dt>May sign</dt>
        <dd>
          <Mono>{account.signs}</Mono>
        </dd>
      </dl>
      {account.proposed ? (
        <Lead>You are signed in to it on this computer. Nothing else should run in it.</Lead>
      ) : (
        <Note>Use it only if nothing else runs in it. ritueel cannot see that.</Note>
      )}
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'account-yes' })}>
          Yes, go on
        </Button>
        <Button onClick={() => void engine.act({ do: 'account-other' })}>Show another account</Button>
      </Actions>
    </>
  );
}

export function SignAccount({ step, now }: StepProps<'sign-account'>) {
  const engine = useEngine();
  const { account } = now;
  if (!account) return null;
  const role = <Mono>{account.signs}</Mono>;
  return (
    <>
      <H1>{`Is this the right account for ${step.key}?`}</H1>
      <dl className="facts">
        <Named account={account} />
        <dt>May make the key</dt>
        <dd>
          <Mono>{account.makes}</Mono>
        </dd>
        <dt>May sign</dt>
        <dd>{role}</dd>
        <dt>You check</dt>
        <dd>
          ritueel does not read the rules of a role. Check in the cloud account that only <T>{account.only}</T> can take {role}, and no person
          {account.withMain === true && <>; and that {role} cannot use your main key, which is in this account too</>}
          {account.withMain === false && '; and that no role of this account can use your main key, which is in another account'}
        </dd>
      </dl>
      <Lead>{`${step.key} will sign without a person. Your main key always needs you.`}</Lead>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'account-yes' })}>
          Yes, go on
        </Button>
      </Actions>
    </>
  );
}
