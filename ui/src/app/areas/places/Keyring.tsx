// The keyring file holds the public keys of a project. ritueel publishes it nowhere: the person does.
import { Fragment } from 'react';
import { Desk, KeyLane } from '../../draw/Desk';
import { useEngine } from '../../engine/context';
import { Actions, Button, DoneLine, H1, Lead, Quiet } from '../../ui/bits';
import { H2, PlaceList, PlaceRow } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

export function Keyring({ now }: StepProps<'keyring'>) {
  const engine = useEngine();
  const file = now.keyring;
  if (!file) return null;
  const saved = now.phase === 'done';
  return (
    <>
      <div>
        {saved ? (
          <>
            <H1>Your keyring file is saved.</H1>
            <DoneLine>ritueel publishes nothing. That part is yours.</DoneLine>
            <Actions>
              <Button tone="main" onClick={() => void engine.act({ do: 'next' })}>
                Continue
              </Button>
            </Actions>
          </>
        ) : (
          <>
            <H1>Save the file that checks your releases.</H1>
            <Lead>
              <T>{`It holds the public keys of “${file.project}”. Whoever checks your releases needs it. It holds nothing secret.`}</T>
            </Lead>
            <PlaceList>
              <PlaceRow
                name="Save in"
                button={
                  <Button small aria-label="Change the place of the file" onClick={() => void engine.act({ do: 'keyring-place' })}>
                    Change
                  </Button>
                }
              >
                <Mono>{`${file.savedIn}/${file.file}`}</Mono>
              </PlaceRow>
            </PlaceList>
            <Actions>
              <Button tone="main" onClick={() => void engine.act({ do: 'keyring-save' })}>
                Save the file
              </Button>
            </Actions>
          </>
        )}
        {file.prints.length > 0 && (
          <div className="mt-4.5 max-w-[620px]">
            <H2>Fingerprints</H2>
            {file.prints.map((print) => (
              <p key={print.name} className="mb-2 text-small break-words">
                {print.name && (
                  <b className="block">
                    <Mono>{print.name}</Mono>
                  </b>
                )}
                {/* A line breaks at a space, never inside a group of signs: the person compares them. */}
                {print.text.split(/(?<= )/).map((group, i) => (
                  <Fragment key={i}>
                    <Mono>{group}</Mono>
                    <wbr />
                  </Fragment>
                ))}
              </p>
            ))}
          </div>
        )}
        <H2>What to publish, and where</H2>
        <Quiet>
          <T>{`The keyring file: in the repository of “${file.project}” and on its release page, with a page that says how to check a release. The fingerprints: on the site of the project and in its security file. The public key also belongs on two key servers: this window does not send it for a software key.`}</T>
        </Quiet>
        <Quiet>
          <T>{`The releases are signed as ${file.address}. After each renewal you get a new keyring file: publish it in place of the old one.`}</T>
        </Quiet>
      </div>
      <Desk>
        <KeyLane thing={{ name: 'keyring', kind: 'document', role: 'root' }} size="big" say={saved ? `saved in ${file.savedIn}` : file.file} done={saved} />
      </Desk>
    </>
  );
}
