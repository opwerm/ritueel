// The root certificate is a file that the person gives out. ritueel sends it nowhere, and cannot see who has it.
import { Fragment } from 'react';
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine } from '../../engine/context';
import { Actions, Button, DoneLine, H1, Lead, OutLink, Quiet } from '../../ui/bits';
import { H2, PlaceList, PlaceRow } from '../../ui/layout';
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
        {file.prints.length > 0 && (
          <div className="mt-4.5 max-w-[620px]">
            <H2>{file.prints.length > 1 ? 'Fingerprints (SHA-256)' : 'Fingerprint (SHA-256)'}</H2>
            {file.prints.map((print) => (
              <p key={print.name} className="mb-2 text-small break-words">
                {print.name && <b className="block">{<Mono>{print.name}</Mono>}</b>}
                {/* A line breaks after a colon, never inside a pair of signs: the person compares them. */}
                {print.text.split(/(?<=:)/).map((pair, i) => (
                  <Fragment key={i}>
                    <Mono>{pair}</Mono>
                    <wbr />
                  </Fragment>
                ))}
              </p>
            ))}
          </div>
        )}
        <Quiet>
          The page “What is a private PKI?” shows how to install the file, system by system: <OutLink to={{ page: 'learn', slug: 'chain-private-pki' }} />
        </Quiet>
        <Quiet>
          <T>
            {step.newOf === undefined
              ? `After a renewal you get a new file. Your machines need it before this one ends, on ${file.until}.`
              : 'Your machines need this file before the old one ends.'}
          </T>
        </Quiet>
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
