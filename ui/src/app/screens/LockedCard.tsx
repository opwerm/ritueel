// The page of a locked root card, and the pages of its unlock: what is unchanged, what to do, and how it ended. The words are
// those of the command line (ritueel cards unlock), without its commands. The passphrase, the new PIN and the name of the
// card are asked on the question page; the click on "Unlock" is never the yes.
import type { ReactNode } from 'react';
import { TouchDesk } from '../draw/Desk';
import { useEngine, useOutfit, useView } from '../engine/context';
import type { UnlockEnd } from '../engine/types';
import { labelOf } from '../lib/cardwords';
import { to } from '../lib/route';
import { unlockLine } from '../lines/words';
import { KeptRow } from '../lines/Lines';
import { Actions, Button, H1, Lead, Quiet, TextLink } from '../ui/bits';
import { Mono, T } from '../ui/T';

/** The heading of each end, and what is said under it. `again`: another try can end well. */
const ENDS: Record<Exclude<UnlockEnd, 'asks' | 'working'>, { title: (card: string) => string; text: (card: string) => string; again: boolean }> = {
  done: {
    title: (card) => `${card} is unlocked.`,
    text: () => 'It has the new PIN, with all its tries. Its keys are the same as before. Nothing was signed, and nothing was written. Note the new PIN where you will find it.',
    again: false,
  },
  'one-try': {
    title: () => 'One try left.',
    text: (card) => `Stop and look up the PIN of ${card} before you type again. The card is not locked, and its keys are still on it.`,
    again: false,
  },
  'not-locked': {
    title: (card) => `${card} is not locked.`,
    text: () => 'Its PIN has tries left, so there is nothing to unlock. Look up the PIN.',
    again: false,
  },
  'puk-low': {
    title: (card) => `ritueel does not unlock ${card}.`,
    text: () => 'The secret that unlocks it has too few tries left. Its keys are still on it. Someone sent it a wrong secret before: find out why first.',
    again: false,
  },
  'puk-locked': {
    title: (card) => `${card} cannot be unlocked.`,
    text: () => 'The secret that unlocks it is blocked too. The card counts as lost: use your other root card.',
    again: false,
  },
  'other-keys': {
    title: (card) => `ritueel did not set up ${card}.`,
    text: () => 'The secret that unlocks it is not here. If you set it up with other keys, unlock it with the folder of those keys.',
    again: false,
  },
  'keys-differ': {
    title: (card) => `${card} does not hold your keys.`,
    text: () => 'The keys on it are not the ones in your records, so it is not the card that ritueel set up, or it was reset. Nothing was sent to it.',
    again: false,
  },
  passphrase: {
    title: () => 'The passphrase did not open the file.',
    text: (card) => `No try of the card is used. ${card} is still locked, and its keys are still on it.`,
    again: true,
  },
  'wrong-puk': {
    title: (card) => `${card} did not take the secret of its locked file.`,
    text: () => 'It is still locked. ritueel did not send the secret again. It was changed with another tool, or the card was set up again with other keys.',
    again: false,
  },
  unknown: {
    title: (card) => `${card} did not answer.`,
    text: () => 'It is locked as before, or it has the new PIN. Its keys are still on it. Put the card in and try again: ritueel looks first which of the two it is.',
    again: true,
  },
  unchecked: {
    title: (card) => `${card} took the new PIN.`,
    text: () => 'ritueel could not read its keys again as they were before. Do not use this card before you have compared its keys with your records.',
    again: false,
  },
  failed: {
    title: (card) => `${card} was not unlocked.`,
    text: () => 'Its keys are still on it.',
    again: true,
  },
};

/** A day-to-day card that is locked: ritueel unlocks root cards only. */
const DayCard = ({ label, back }: { label: string; back: ReactNode }) => (
  <>
    <H1>{`${label} is locked.`}</H1>
    <Lead>Its keys are still on it. ritueel unlocks root cards only. Do not reset the card: a reset erases its keys.</Lead>
    <Actions>{back}</Actions>
  </>
);

/** `back`: the way back, in one row with the button of the page. */
export function LockedCard({ name, back }: { name: string; back?: ReactNode }) {
  const view = useView();
  const engine = useEngine();
  const { Question } = useOutfit();
  const card = view.cards.find((c) => c.name === name);
  if (!card)
    return (
      <>
        <H1>This card is not here any more.</H1>
        <Actions>{back}</Actions>
      </>
    );
  // The headlines and the buttons say the card with how it looks; the sentences say its name.
  const label = labelOf(name, card);
  if (card.role !== 'root') return <DayCard label={label} back={back} />;
  const unlock = view.just?.unlock?.card === name ? view.just.unlock : undefined;
  const lost = <TextLink to={to.area('wrong-card', name, 'lost')}>{`${name} cannot be unlocked`}</TextLink>;
  const plugIn = !card.plugged && (
    <>
      <p className="mb-2 font-semibold">{`Plug in ${name}.`}</p>
      <TouchDesk needs={[name]} only={false} now={{ phase: 'cards' }} />
    </>
  );
  const start = (words: string) =>
    card.plugged && (
      <Button tone="main" onClick={() => void engine.act({ do: 'unlock', card: name })}>
        {words}
      </Button>
    );
  const lines = !!unlock?.lines.length && (
    <ul className="mb-4 max-w-[540px]">
      {unlock.lines.map((line, i) =>
        line.finished ? (
          <KeptRow key={i}>{unlockLine(line.code, line.card)}</KeptRow>
        ) : (
          <li key={i} className="py-1">
            <T>{unlockLine(line.code, line.card)}</T>
          </li>
        ),
      )}
    </ul>
  );

  if (unlock?.end === 'asks' && unlock.ask) {
    return (
      <>
        <H1>{`Unlock ${label}.`}</H1>
        <Lead>You type the passphrase of its locked file and choose a new PIN. The keys stay.</Lead>
        <Question ask={unlock.ask} go={`Unlock ${label}`} />
        <Actions>{back}</Actions>
      </>
    );
  }
  if (unlock?.end === 'working') {
    return (
      <>
        <H1>{`Unlocking ${label}.`}</H1>
        <Lead>Leave the card plugged in.</Lead>
        {lines}
        <Actions>{back}</Actions>
      </>
    );
  }
  if (unlock && unlock.end !== 'asks') {
    const end = ENDS[unlock.end];
    return (
      <>
        <H1>{end.title(label)}</H1>
        <Lead>{[unlock.why, end.text(name)].filter(Boolean).join(' ')}</Lead>
        {lines}
        {end.again && plugIn}
        <Actions>
          {end.again && start('Try again')}
          {back}
        </Actions>
        {unlock.end !== 'done' && unlock.end !== 'not-locked' && (
          <div className="mt-4">
            <Quiet>{lost}</Quiet>
          </div>
        )}
      </>
    );
  }
  return (
    <>
      <H1>{`${label} is locked.`}</H1>
      <Lead>{`Its PIN was wrong too often, and the card takes no PIN now. What is unchanged: your keys are still on ${name}. Nothing was signed.`}</Lead>
      <p className="mb-4 max-w-[620px]">
        <T>ritueel keeps the secret that unlocks this card in a locked file. You type the passphrase of that file and choose a new PIN. The keys stay.</T>
      </p>
      {plugIn}
      <Actions>
        {start(`Unlock ${label}`)}
        {back}
      </Actions>
      <div className="mt-4">
        <Quiet>{lost}</Quiet>
      </div>
      {/* No link: the site has no help page yet. */}
      <Quiet>
        Help code <Mono>pin-locked</Mono>
      </Quiet>
    </>
  );
}
