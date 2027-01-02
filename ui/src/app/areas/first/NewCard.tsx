// A new card: plug it in, choose its PIN, touch it.
import type { ReactNode } from 'react';
import { NewCardDesk } from '../../draw/Desk';
import { useEngine, useOutfit, useView } from '../../engine/context';
import { formWords, labelOf, numberWords, touchWords } from '../../lib/cardwords';
import { Lines } from '../../lines/Lines';
import { Actions, Button, DoneLine, H1, HelpLine, Lead, Note, Quiet } from '../../ui/bits';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';
import { ChooseCard } from './ChooseCard';
import { LookCard } from './LookCard';

const NTH = ['a', 'a second', 'a third', 'a fourth', 'a fifth'];

export function NewCard({ step, now }: StepProps<'new-card'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const { cards } = useView();
  const name = step.card;
  // The card of this step, and before it is one the card that ritueel already knows by the name.
  const card = cards.find((c) => c.id === now.fresh) ?? cards.find((c) => c.name === name);
  let top: ReactNode;

  if (now.phase === 'plug') {
    top = (
      <>
        <H1>{`Plug in ${NTH[step.nth - 1] ?? 'another'} new card.`}</H1>
        <Lead>
          {`It becomes ${name}. Use an empty card. If it holds keys, ritueel stops and changes nothing. ritueel empties the GPG part of a card itself: on the page of the card, or with “ritueel cards reset NAME gpg”. What ritueel does not empty, such as the PIV part, is emptied with the program ykman, by “ykman openpgp reset” and “ykman piv reset”: each erases every key in that part for ever. Before a reset with ykman, unplug every other YubiKey, so that only that card is plugged in, and look twice which card it is. The guide “Prepare a root card” in the files of ritueel shows a reset and its check.${cards.some((c) => c.name) ? ' Your other cards can stay plugged in.' : ''}`}
        </Lead>
        {now.stop?.why === 'unplugged' && <Note>The card was unplugged. Plug it in again.</Note>}
      </>
    );
  } else if (now.phase === 'pick') {
    // The list takes the whole width, and stands for the drawing of the computer.
    return (
      <div className="col-span-full">
        <ChooseCard name={name} now={now} />
      </div>
    );
  } else if (now.phase === 'look') {
    // The page takes the whole width, and draws the card itself.
    return (
      <div className="col-span-full">
        {/* Another card starts with its own words, and not with those typed for the one before it. */}
        <LookCard key={now.fresh} thing={{ name, kind: 'card', role: step.role, colour: step.colour }} now={now} />
      </div>
    );
  } else if (now.phase === 'pin') {
    const words = [card?.look, card?.note, formWords(card?.form), card?.firmware ? `firmware ${card.firmware}` : '', numberWords(card?.number).toLowerCase()].filter(Boolean).join(', ');
    top = (
      <>
        <H1>{`This card becomes ${labelOf(name, card)}.`}</H1>
        <Lead>
          Write{' '}
          <b>
            <Mono>{name}</Mono>
          </b>{' '}
          {`on the card itself, with a pen or a sticker. Then choose its ${step.role === 'root' ? 'PIN' : 'GPG PIN'}.`}
        </Lead>
        {words && <Quiet>{`The card: ${words}.`}</Quiet>}
        {now.ask && <Question ask={now.ask} go={`Make ${name} ready`} />}
        {now.chose && (
          <Actions>
            <Button onClick={() => void engine.act({ do: 'pick', card: '' })}>Back to the cards</Button>
          </Actions>
        )}
      </>
    );
  } else if (now.phase === 'touch') {
    top = (
      <>
        <H1>{`Touch ${labelOf(name, card)}.`}</H1>
        <Lead>{`The card blinks. ${touchWords(card?.shape)}`}</Lead>
        <Lines step={step} now={now} head="" />
      </>
    );
  } else if (now.phase === 'missed') {
    top = (
      <>
        <H1>The touch came too late.</H1>
        <Lead>Nothing is lost. A card waits about 15 seconds for a touch.</Lead>
        <Actions close>
          <Button tone="main" onClick={() => void engine.act({ do: 'again' })}>
            {`Continue with ${labelOf(name, card)}`}
          </Button>
        </Actions>
        <HelpLine code="touch-late" />
      </>
    );
  } else {
    top = (
      <>
        <H1>{`${labelOf(name, card)} is ready.`}</H1>
        <DoneLine>ritueel knows this card now.</DoneLine>
        <Lines step={step} now={now} head="" />
      </>
    );
  }
  return (
    <>
      <div>{top}</div>
      <NewCardDesk step={step} now={now} />
    </>
  );
}
