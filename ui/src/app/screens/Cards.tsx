// The second tab, "Cards": one picture for each card. A card is not a key, and what a person loses is a card.
import { Art } from '../draw/Art';
import { Mark } from '../draw/marks';
import { useView } from '../engine/context';
import type { Card, Thing } from '../engine/types';
import { to } from '../lib/route';
import { H1, Later, Lead } from '../ui/bits';
import { Mono, T } from '../ui/T';
import { Foot } from './Keys';

const GROUPS: { role: Thing['role']; title: string; kind: string }[] = [
  { role: 'root', title: 'Root cards', kind: 'Root card' },
  { role: 'day', title: 'Day-to-day cards', kind: 'Day-to-day card' },
  { role: 'sign', title: 'Signing cards', kind: 'Signing card' },
];

const CardTile = ({ card, kind }: { card: Card; kind: string }) => (
  <li>
    <a className="tile" href={to.area('card', card.id)}>
      <span className="arts">
        <Art thing={card} />
      </span>
      <b>
        <Mono>{card.name}</Mono>
        {card.plugged && <span className="badge">Plugged in</span>}
      </b>
      <span className="tile-k">{kind}</span>
      {card.holds.map((line, i) => (
        <span className="tile-d" key={i}>
          <T>{line}</T>
        </span>
      ))}
      <span className={card.good ? 'tile-s ok' : 'tile-s'}>
        {card.good && <Mark name="tick" />}
        <span>
          <T>{card.state}</T>
        </span>
      </span>
    </a>
  </li>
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
            <h2 className="cardgroup">{title}</h2>
            <ul className="shelf">
              {group.map((card) => (
                <CardTile key={card.id} card={card} kind={kind} />
              ))}
            </ul>
          </section>
        );
      })}
      <p className="quiet">
        Plug in a card that is not here, and ritueel shows it. A card that ritueel did not set up is only read.
        <Later />
      </p>
      <Foot />
    </section>
  );
}
