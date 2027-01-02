// "Something is wrong with root-a", from a stopped plan: the card is locked, or it is lost or broken.
import { useEngine, useView } from '../engine/context';
import { labelOf } from '../lib/cardwords';
import { swapTo, to } from '../lib/route';
import { Actions, Button, Dashed, GoTo, H1, Lead, Quiet } from '../ui/bits';
import { Doing, Doings } from '../ui/layout';
import { LockedCard } from './LockedCard';

export function WrongCard({ rest }: { rest: string[] }) {
  const [name = '', what] = rest;
  const { cards, changes } = useView();
  const engine = useEngine();
  const card = cards.find((c) => c.name === name);
  const here = to.area('wrong-card', name);
  const { goal } = useView();
  const out = goal ? to.keys : to.cards;
  const back = <GoTo to={what ? here : out}>{what ? `Back to what is wrong with ${name}` : goal ? 'Back to the plan' : 'Back to your cards'}</GoTo>;
  if (!card) {
    return (
      <section>
        <H1>This card is not here any more.</H1>
        <Actions>
          <GoTo to={to.keys}>Back to the plan</GoTo>
        </Actions>
      </section>
    );
  }
  if (what === 'locked') {
    return (
      <section className="max-w-[720px]">
        <LockedCard name={name} back={back} />
      </section>
    );
  }
  if (what === 'lost') {
    const facts = changes?.cards.find((c) => c.id === card.id);
    const holds = card.holds.length > 0 || !!facts?.keys.length;
    const end = (next: string) => () => {
      void engine.act({ do: 'end-plan' });
      swapTo(next);
    };
    return (
      <section className="max-w-[720px]">
        <H1>{`${labelOf(name, card)} is lost or broken.`}</H1>
        {facts?.lost && !goal ? (
          <Actions>
            <GoTo tone="main" to={to.area('card', card.id, 'lost')}>
              See what to do
            </GoTo>
            {back}
          </Actions>
        ) : facts?.lost ? (
          <>
            <Lead>{`First this plan is ended. Then ritueel shows how to end the keys of ${name}, and how a new card takes its place.`}</Lead>
            <Quiet>Nothing else changes now: you read the new plan before you start it.</Quiet>
            <Actions>
              <Button tone="main" onClick={end(to.area('card', card.id, 'lost'))}>
                {`End this plan and see what to do`}
              </Button>
              {back}
            </Actions>
          </>
        ) : holds ? (
          <>
            <Dashed>What to do when this card is lost is not part of this window yet. The plan waits.</Dashed>
            <Actions>{back}</Actions>
          </>
        ) : (
          <>
            <Lead>{`ritueel knows of no key on ${name}. End this plan, and start it again with another card.`}</Lead>
            <Actions>
              <GoTo tone="main" to={to.area('end-plan')}>
                End this plan
              </GoTo>
              {back}
            </Actions>
          </>
        )}
      </section>
    );
  }
  return (
    <section className="max-w-[720px]">
      <H1>{`Something is wrong with ${name}.`}</H1>
      <Lead>What happened?</Lead>
      <Doings>
        <Doing href={to.area('wrong-card', name, 'locked')} title="It is locked" text="Three wrong PINs lock a card." />
        <Doing href={to.area('wrong-card', name, 'lost')} title="It is lost or broken" text="You cannot use it any more." />
      </Doings>
      <Actions>{back}</Actions>
    </section>
  );
}
