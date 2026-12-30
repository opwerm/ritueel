import { useEffect, useRef } from 'react';
import { useEngine, useOutfit } from '../../engine/context';
import { Actions, Button, ErrorLine, H1, Lead, Radios } from '../../ui/bits';
import { Fact, Facts } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import type { StepProps } from '../area';

/** The first and the last block of a fingerprint, for one line. */
const ends = (fingerprint: string) => {
  const blocks = fingerprint.split(' ');
  return blocks.length < 3 ? fingerprint : `${blocks[0]} … ${blocks[blocks.length - 1]}`;
};
/** Three blocks at the start and two at the end, for the page that asks whether it is the right key. */
const middle = (fingerprint: string) => {
  const blocks = fingerprint.split(' ');
  return blocks.length < 7 ? fingerprint : `${blocks.slice(0, 3).join(' ')} … ${blocks.slice(-2).join(' ')}`;
};

export function OldKey({ goal, now }: StepProps<'old-key'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const pick = useRef<HTMLButtonElement>(null);
  const old = now.oldKey;
  const noFile = !!old?.noFile;
  useEffect(() => {
    if (noFile) pick.current?.focus();
  }, [noFile]);
  if (!old) return null;

  if (old.opened) {
    const key = old.opened;
    return (
      <>
        <H1>Is this your old key?</H1>
        <Facts>
          <Fact name="Name">{key.name}</Fact>
          <Fact name="Address">{key.address}</Fact>
          <Fact name="Fingerprint">
            <Mono>{middle(key.fingerprint)}</Mono>
          </Fact>
          <Fact name="Made on">{key.made}</Fact>
        </Facts>
        <Lead>Your new keys get the same name and address.</Lead>
        <Actions>
          <Button tone="main" onClick={() => void engine.act({ do: 'next' })}>
            Yes, go on
          </Button>
          <Button onClick={() => void engine.act({ do: 'old-key-other' })}>Open another file</Button>
        </Actions>
      </>
    );
  }

  const { inGpg } = old;
  return (
    <>
      <H1>Open your old key.</H1>
      <Lead>
        {goal.place === 'file'
          ? 'It stays your main key. ritueel keeps it in a locked file, and it signs for your new day-to-day cards.'
          : 'It signs for your new keys, so that people who trust the old key can trust the new ones. The old key stays valid until you end it, on a later day.'}
      </Lead>
      <Radios
        name="old-key-from"
        legend="Which key"
        value={old.from}
        onPick={(from) => void engine.act({ do: 'old-key-from', from })}
        options={[
          {
            value: 'gpg',
            label: 'The key that GPG has on this computer',
            more: (
              <>
                <T>{`${inGpg.name}, ${inGpg.address}, `}</T>
                <Mono>{ends(inGpg.fingerprint)}</Mono>
                <T>{`, made on ${inGpg.made}`}</T>
              </>
            ),
          },
          { value: 'file', label: 'A key in a file' },
        ]}
      >
        {old.from === 'file' && (
          <>
            <div className="mt-0.5 ml-7.5 flex gap-2">
              <Button small ref={pick} aria-describedby={noFile ? 'e-file' : undefined} onClick={() => void engine.act({ do: 'old-key-file' })}>
                {old.file ? 'Change' : 'Choose a file'}
              </Button>
              <span className="self-center font-mono text-small wrap-anywhere">
                <T>{old.file ?? 'no file chosen'}</T>
              </span>
            </div>
            {noFile && (
              <ErrorLine id="e-file" under>
                Choose the file first.
              </ErrorLine>
            )}
          </>
        )}
      </Radios>
      {now.ask && <Question ask={now.ask} go="Open the old key" />}
      {old.none && (
        <Actions>
          <Button onClick={() => void engine.act({ do: 'old-key-none' })}>I have no GPG key yet</Button>
        </Actions>
      )}
    </>
  );
}
