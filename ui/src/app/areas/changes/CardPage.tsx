// "card/<id>": the sheet of one card. What it is, what it holds for whom, whether the card itself is up to date, and what can
// happen to it. "Lost or stolen" is here, because what a person loses is a card.
import type { ReactNode } from 'react';
import { useEngine, useView } from '../../engine/context';
import type { CardFacts } from '../../engine/changes';
import type { Card, Thing } from '../../engine/types';
import { to } from '../../lib/route';
import { list } from '../../lib/words';
import { Actions, Check, GoTo, H1, Later } from '../../ui/bits';
import { T } from '../../ui/T';
import { GoalPage } from './Goal';
import { link } from './links';
import { Sheet, type Doing } from './Sheet';

export function CardPage({ rest }: { rest: string[] }) {
  const { cards, changes } = useView();
  const [id = '', page] = rest;
  const card = cards.find((c) => c.id === id && c.name);
  if (!card) {
    return (
      <section>
        <H1>This card is not here any more.</H1>
        <Actions>
          <GoTo to={to.cards}>Back</GoTo>
        </Actions>
      </section>
    );
  }
  const facts = changes?.cards.find((c) => c.id === id);
  const back = link.card(id);
  if (page === 'lost' && facts?.lost) return <GoalPage want={{ goal: 'lost-card', card: id }} back={back} />;
  if (page === 'up' && facts?.lacks) return <GoalPage want={{ goal: 'card-up', card: id }} back={back} />;
  return <CardSheet card={card} facts={facts} />;
}

const KIND: Record<Thing['role'], string> = { root: 'root card', day: 'day-to-day card', sign: 'signing card', old: 'card', new: 'card' };
const WHAT: Partial<Record<Thing['role'], string>> = {
  root: 'A card that holds root keys and main keys. It stays locked away, and comes out a few times a year',
  day: 'The card that you use every day: it signs, logs in and opens mail',
  sign: 'A card that signs releases. A person plugs it in and touches it',
};
const COUNT = ['', '', '', 'three', 'four', 'five', 'six', 'seven', 'eight'];
const allKeys = (n: number) => (n === 1 ? 'the key on it' : n === 2 ? 'both keys on it' : `all ${COUNT[n] ?? n} keys on it`);

export function CardSheet({ card, facts }: { card: Card; facts: CardFacts | undefined }) {
  const engine = useEngine();
  const { id, name, role } = card;
  const keys = facts?.keys ?? [];
  const owners = facts?.owners ?? [];
  const many = owners.length > 1;

  const doings: Doing[] = [];
  if (facts?.lost) {
    const { keys: n, cards } = facts.lost;
    doings.push({
      to: link.card(id, 'lost'),
      title: 'It is lost or stolen',
      text:
        role === 'root'
          ? `Once for the card: ritueel ends ${allKeys(n)}${many ? `, of ${list(owners)}` : ''}, and a new card takes its place. ${cards}`
          : 'ritueel ends its keys. Then you can make a new day-to-day card.',
    });
  }
  if (facts?.lacks) doings.push({ to: link.card(id, 'up'), title: 'Bring it up to date', text: `The card gets ${facts.lacks}. Its other keys stay as they are.` });

  const holds: ReactNode = keys.length ? (
    <ul className="holdlist">
      {keys.map((key, i) => (
        <li key={i}>
          <a className="linkbtn" href={link.key(key.id)}>
            <T>{key.text}</T>
          </a>
        </li>
      ))}
    </ul>
  ) : (
    'no valid key'
  );
  const size = facts?.pin && `${facts.pin.shortest} to ${facts.pin.longest} characters`;
  const pin =
    size &&
    `${facts?.pin?.which === 'root-card' ? `One PIN for all root keys on this card: ${size}.` : `The GPG PIN: ${size}, letters too.`} Not the PIN you use for websites. Three wrong tries lock the card${many ? `, for ${list(owners)}` : ''}`;

  const told = facts?.told;
  return (
    <Sheet
      kicker="Your cards"
      title={`The ${KIND[role]} ${name}.`}
      things={[card]}
      facts={[
        ['What it is', WHAT[role] ?? 'A card'],
        ['Holds', holds],
        ['State', `${card.plugged ? 'Plugged in. ' : ''}${card.state}`],
        ...(pin ? [['PIN', pin] satisfies [string, string]] : []),
      ]}
      doings={doings}
      more={
        told !== undefined && (
          <>
            <Check
              checked={told !== ''}
              onChange={(on) => void engine.act({ do: 'card-told', card: id, told: on })}
              more={`ritueel cannot see that. ${told ? `You ticked this on ${told}.` : 'Tick it when it is done.'}`}
            >
              Its login key is on my servers and on GitHub
            </Check>
            <p className="quiet">
              The websites that this card logs in to: not shown yet.
              <Later />
            </p>
          </>
        )
      }
      back={to.cards}
    />
  );
}
