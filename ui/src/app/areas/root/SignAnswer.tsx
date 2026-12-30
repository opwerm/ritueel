// Signing an intermediate with a root that is on no card: its account or its passphrase, right before it signs. And the files
// of the answer. With a root card the page of the touches comes instead (runs.ts).
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine, useOutfit } from '../../engine/context';
import { Actions, Button, DoneLine, H1, Lead, Quiet } from '../../ui/bits';
import { Fact, Facts, PlaceList, PlaceRow } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

export function RootAccount({ step, now }: StepProps<'sign-cloud'>) {
  const engine = useEngine();
  const { account } = now;
  if (!account) return null;
  return (
    <>
      <H1>Is this the account of your root?</H1>
      <Facts>
        <Fact name="Account">
          {`${account.name}, `}
          <span className="whitespace-nowrap">
            <Mono>{account.number}</Mono>
          </span>
        </Fact>
        <Fact name="Key service">{account.service}</Fact>
        <Fact name="Your root key">
          <Mono>{step.thing.name}</Mono>
        </Fact>
        <Fact name="May sign">
          <Mono>{account.signs}</Mono>
        </Fact>
      </Facts>
      <Lead>You are signed in to it on this computer. After your yes the cloud service signs the certificate with your root key.</Lead>
      <Quiet>Another account here? Press “Stop for now”, sign in to the account of your root, and go on.</Quiet>
      <Actions>
        <Button tone="main" onClick={() => void engine.act({ do: 'sign-cloud-yes' })}>
          Yes, sign
        </Button>
      </Actions>
    </>
  );
}

export function Unlock({ step, now }: StepProps<'sign-unlock'>) {
  const { Question } = useOutfit();
  return (
    <>
      <div>
        <H1>Open the locked file of your root.</H1>
        <Lead>ritueel opens it only to sign this one certificate, and closes it again.</Lead>
        {now.ask && <Question ask={now.ask} go="Open it, and sign" />}
      </div>
      <Desk>
        <KeyLane thing={step.thing} size="big" say="locked" />
      </Desk>
    </>
  );
}

export function Answer({ now }: StepProps<'sign-answer'>) {
  const engine = useEngine();
  const { answer, program, service = '' } = now.root?.sign ?? {};
  if (!answer || !program) return null;
  const { files, savedIn } = answer;
  const saved = now.phase === 'done';
  const several = files.length > 1;
  const what = several ? 'files' : 'file';
  return (
    <>
      <div>
        {saved ? (
          <>
            <H1>{`The answer ${what} ${several ? 'are' : 'is'} saved.`}</H1>
            <DoneLine>{`Next: how to install ${several ? 'them' : 'it'} in ${program.title}.`}</DoneLine>
          </>
        ) : (
          <>
            <H1>Save the answer.</H1>
            <Lead>
              {program.plain
                ? `One file: the certificate of ${service}, and nothing else. Your root certificate is not in it: that comes from the files of your root.`
                : `Two files for ${program.title}: the certificate of ${service}, and the result that belongs to its request.`}
            </Lead>
            <PlaceList>
              <PlaceRow
                name="Save in"
                button={
                  <Button small aria-label="Change the place of the answer" onClick={() => void engine.act({ do: 'sign-answer-place' })}>
                    Change
                  </Button>
                }
              >
                <Mono>{savedIn}</Mono>
              </PlaceRow>
              {files.map((file, i) => (
                <PlaceRow key={i} name={several ? `File ${i + 1}` : 'File'}>
                  <Mono>{file}</Mono>
                </PlaceRow>
              ))}
            </PlaceList>
            <Actions>
              <Button tone="main" onClick={() => void engine.act({ do: 'sign-answer-save' })}>
                {`Save the ${what}`}
              </Button>
            </Actions>
          </>
        )}
      </div>
      <Desk>
        <KeyLane thing={{ name: `certificate of ${service}`, kind: 'document', role: 'sign', colour: 'blue' }} size="big" say={saved ? `saved in ${savedIn}` : 'signed by your root key'} done={saved} />
      </Desk>
    </>
  );
}
