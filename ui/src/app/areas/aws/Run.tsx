// A ceremony that works in AWS KMS: what is made or signed and where, the yes by typing a name, and the waiting.
import { useEngine, useOutfit } from '../../engine/context';
import type { AwsRun } from '../../engine/aws';
import { Actions, Button, DoneLine, H1, Lead, Note } from '../../ui/bits';
import { Fact, Facts } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

const WORDS: Record<AwsRun, { title: string; run: string; go: string; done: string }> = {
  'cloud-root': { title: 'Make the root key.', run: 'AWS makes your root key.', go: 'Make the key', done: 'Your root key is made.' },
  'cloud-renew': { title: 'Renew your root.', run: 'Your root signs in AWS KMS.', go: 'Renew', done: 'Your root has its new last day.' },
  'cloud-sign': { title: 'Sign the certificate.', run: 'Your root signs in AWS KMS.', go: 'Sign', done: 'The certificate is signed.' },
};

export function Run({ step, now }: StepProps<'aws-run'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const words = WORDS[step.run];

  if (now.phase === 'done') {
    return (
      <>
        <H1>{words.done}</H1>
        <DoneLine>
          Account <Mono>{step.account}</Mono>, Region {step.region}.
        </DoneLine>
      </>
    );
  }
  if (now.phase === 'run' || now.phase === 'work') {
    return (
      <>
        <H1>{words.run}</H1>
        <Lead>Waits of AWS can take minutes. Leave this window open. You need no card.</Lead>
      </>
    );
  }
  if (now.phase === 'missed') {
    const signedOut = now.stop?.why === 'signed-out';
    return (
      <>
        <H1>{signedOut ? 'The session in AWS ended.' : 'This step stopped.'}</H1>
        <Lead>
          {signedOut
            ? 'Sign in again in a terminal. Then ritueel looks at your sign-in once more.'
            : 'ritueel never goes on in the middle of this step. It closes the stopped try after your yes, and starts again.'}
        </Lead>
        {!signedOut && step.run === 'cloud-root' && (
          <Note>
            If the account, a Region or a role is wrong, do not try again: stop, end this plan and begin again. ritueel writes these
            values once, and cannot change them.
          </Note>
        )}
        <Actions close>
          <Button tone="main" onClick={() => void engine.act({ do: 'again' })}>
            Try again
          </Button>
        </Actions>
      </>
    );
  }
  return (
    <>
      <H1>{words.title}</H1>
      <Facts>
        <Fact name="Account">
          <Mono>{step.account}</Mono>
        </Fact>
        <Fact name="Regions">{`${step.region}, copy in ${step.replicaRegion}`}</Fact>
        {step.facts.map((fact) => (
          <Fact key={fact.name} name={fact.name}>
            {fact.text}
          </Fact>
        ))}
      </Facts>
      {step.sure.map((sure) => (
        <Note key={sure}>{sure}</Note>
      ))}
      {now.ask && <Question ask={now.ask} go={words.go} />}
    </>
  );
}
