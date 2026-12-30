// The root certificate is a file that the person gives out. ritueel sends it nowhere, and cannot see who has it.
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine } from '../../engine/context';
import { Actions, Button, DoneLine, H1, Lead } from '../../ui/bits';
import { PlaceList, PlaceRow } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

export function Certificate({ step, now }: StepProps<'root-certificate'>) {
  const engine = useEngine();
  const file = now.root?.certificate;
  if (!file) return null;
  const saved = now.phase === 'done';
  const isNew = step.newOf === undefined ? '' : 'new ';
  return (
    <>
      <div>
        {saved ? (
          <>
            <H1>{`Your ${isNew}root certificate is saved.`}</H1>
            <DoneLine>ritueel cannot see which machines have it. That part is yours.</DoneLine>
            <Actions>
              <Button tone="main" onClick={() => void engine.act({ do: 'next' })}>
                Continue
              </Button>
            </Actions>
          </>
        ) : (
          <>
            <H1>{`Take your ${isNew}root certificate.`}</H1>
            <Lead>
              {`It is a file${step.both ? ', with the certificates of both root keys' : ''}. A machine that has it trusts everything that your root signs. ritueel gives it to nobody: you install it yourself, on every machine that must trust your root.`}
            </Lead>
            <PlaceList>
              <PlaceRow
                name="Save in"
                button={
                  <Button small aria-label="Change the place of the file" onClick={() => void engine.act({ do: 'root-certificate-place' })}>
                    Change
                  </Button>
                }
              >
                <Mono>{file.savedIn}</Mono>
              </PlaceRow>
            </PlaceList>
            <Actions>
              <Button tone="main" onClick={() => void engine.act({ do: 'root-certificate-save' })}>
                Save the file
              </Button>
            </Actions>
          </>
        )}
      </div>
      <Desk>
        <KeyLane
          thing={{ name: 'root certificate', kind: 'document', role: 'root', colour: step.colour }}
          size="big"
          say={saved ? `saved in ${file.savedIn}` : `“${file.root}”, valid until ${file.until}`}
          done={saved}
        />
      </Desk>
    </>
  );
}
