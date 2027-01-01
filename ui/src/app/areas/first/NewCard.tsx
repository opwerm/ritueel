// A new card: plug it in, choose its PIN, touch it.
import type { ReactNode } from 'react';
import { NewCardDesk } from '../../draw/Desk';
import { useEngine, useOutfit, useView } from '../../engine/context';
import { Lines } from '../../lines/Lines';
import { Actions, Button, DoneLine, H1, HelpLine, Lead, Note } from '../../ui/bits';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

const NTH = ['a', 'a second', 'a third', 'a fourth', 'a fifth'];

export function NewCard({ step, now }: StepProps<'new-card'>) {
  const engine = useEngine();
  const { Question } = useOutfit();
  const { cards } = useView();
  const name = step.card;
  let top: ReactNode;

  if (now.phase === 'plug') {
    top = (
      <>
        <H1>{`Plug in ${NTH[step.nth - 1] ?? 'another'} new card.`}</H1>
        <Lead>
          {`It becomes ${name}. Use an empty card. If it holds keys, ritueel stops and changes nothing. A YubiKey is emptied with its program ykman, by “ykman openpgp reset” and “ykman piv reset”: each erases every key in that part for ever. Before a reset, unplug every other YubiKey, so that only that card is plugged in, and look twice which card it is. The guide “Prepare a root card” in the files of ritueel shows a reset and its check.${cards.some((c) => c.name) ? ' Your other cards can stay plugged in.' : ''}`}
        </Lead>
        {(now.freshSeen ?? 0) > 1 && <Note>{`ritueel sees ${now.freshSeen === 2 ? 'two' : now.freshSeen} new cards. Leave only one plugged in. That one becomes ${name}.`}</Note>}
        {now.stop?.why === 'unplugged' && <Note>The card was unplugged. Plug it in again.</Note>}
      </>
    );
  } else if (now.phase === 'pin') {
    top = (
      <>
        <H1>{`This card becomes ${name}.`}</H1>
        <Lead>
          Write{' '}
          <b>
            <Mono>{name}</Mono>
          </b>{' '}
          {`on the card itself, with a pen or a sticker. Then choose its ${step.role === 'root' ? 'PIN' : 'GPG PIN'}.`}
        </Lead>
        {now.ask && <Question ask={now.ask} go={`Make ${name} ready`} />}
      </>
    );
  } else if (now.phase === 'touch') {
    top = (
      <>
        <H1>{`Touch ${name}.`}</H1>
        <Lead>The card blinks. Touch its round contact.</Lead>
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
            {`Continue with ${name}`}
          </Button>
        </Actions>
        <HelpLine code="touch-late" />
      </>
    );
  } else {
    top = (
      <>
        <H1>{`${name} is ready.`}</H1>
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
