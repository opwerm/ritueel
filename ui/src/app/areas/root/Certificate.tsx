// The root certificate is a file that the person gives out. ritueel sends it nowhere, and cannot see who has it.
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine } from '../../engine/context';
import { Actions, Button, DoneLine, H1, Lead } from '../../ui/bits';
import { Mono, T } from '../../ui/T';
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
          </>
        ) : (
          <>
            <H1>{`Take your ${isNew}root certificate.`}</H1>
            <Lead>
              {`It is a file${step.both ? ', with the certificates of both root keys' : ''}. A machine that has it trusts everything that your root signs. ritueel gives it to nobody: you install it yourself, on every machine that must trust your root.`}
            </Lead>
            <ul className="places">
              <li>
                <b>Save in</b>
                <span className="small">
                  <Mono>{file.savedIn}</Mono>
                </span>
                <button type="button" className="btn sm" aria-label="Change the place of the file" onClick={() => void engine.act({ do: 'root-certificate-place' })}>
                  <T>Change</T>
                </button>
              </li>
            </ul>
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
