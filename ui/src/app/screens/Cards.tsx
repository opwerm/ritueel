// The second tab, "Cards": one picture for each card. A card is not a key, and what a person loses is a card.
import { Art } from '../draw/Art';
import { Mark } from '../draw/marks';
import { useView } from '../engine/context';
import type { Card, Thing } from '../engine/types';
import { to } from '../lib/route';
import { Badge, H1, Lead, OutLink, Quiet, TextLink } from '../ui/bits';
import { H2, Shelf, Tile, TileLine } from '../ui/layout';
import { Mono, T } from '../ui/T';
import { Foot } from './Keys';

const GROUPS: { role: Thing['role']; title: string; kind: string }[] = [
  { role: 'root', title: 'Root cards', kind: 'Root card' },
  { role: 'day', title: 'Day-to-day cards', kind: 'Day-to-day card' },
  { role: 'sign', title: 'Signing cards', kind: 'Signing card' },
  // a card that the person named themselves has no role
  { role: 'new', title: 'Other cards', kind: 'Card' },
];

const CardPicture = ({ card, kind }: { card: Card; kind: string }) => (
  <Tile
    href={to.area('card', card.id)}
    arts={<Art thing={card} />}
    name={
      <>
        <Mono>{card.name}</Mono>
        {(card.look || card.note) && <span className="text-small"> ({<T>{card.look || card.note || ''}</T>})</span>}
        {card.plugged && <Badge>Plugged in</Badge>}
      </>
    }
  >
    <span className="block text-small font-semibold">{kind}</span>
    {card.holds.map((line, i) => (
      <TileLine key={i}>{line}</TileLine>
    ))}
    <span className={`mt-1 flex items-baseline gap-1.5 text-small ${card.good ? 'text-ok' : ''}`}>
      {card.good && <Mark name="tick" />}
      <span>
        <T>{card.state}</T>
      </span>
    </span>
  </Tile>
);

export function Cards() {
  const { cards, owners } = useView();
  return (
    <section>
      <H1>Your cards.</H1>
      <Lead>
        {`A card is not a key: one card can hold several keys${owners.length > 1 ? ', of more than one owner' : ''}. What you can lose is a card, so “lost or stolen” starts here, once for the card.`}
      </Lead>
      {GROUPS.map(({ role, title, kind }) => {
        const group = cards.filter((c) => c.name && c.role === role);
        if (!group.length) return null;
        return (
          <section key={role}>
            <H2 className="mt-7.5 max-w-[860px] border-t border-line pt-3.5 text-body">{title}</H2>
            <Shelf className="mt-4.5 mb-8.5">
              {group.map((card) => (
                <CardPicture key={card.id} card={card} kind={kind} />
              ))}
            </Shelf>
          </section>
        );
      })}
      {cards
        .filter((c) => !c.name)
        .map((card) => (
          <p key={card.id} className="mb-2">
            <TextLink to={to.area('on-card', card.id)}>See what is on the YubiKey without a name</TextLink>
          </p>
        ))}
      <Quiet>Plug in a card that is not here, and ritueel shows it.</Quiet>
      <Quiet>
        ritueel does not see a card of another maker than YubiKey. The link to ask for yours opens in your normal browser, and ritueel itself sends nothing: <OutLink to={{ page: 'another-card' }} />
      </Quiet>
      <Foot />
    </section>
  );
}
