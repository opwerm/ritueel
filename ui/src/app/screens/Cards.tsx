// The second tab, "Cards": one picture for each card. A card is not a key, and what a person loses is a card.
import { useEffect, useRef } from 'react';
import { Art } from '../draw/Art';
import { Mark } from '../draw/marks';
import { useEngine, useView } from '../engine/context';
import type { Card, Thing } from '../engine/types';
import { useNoTouchTyping } from '../lib/noTouchTyping';
import { to } from '../lib/route';
import { Actions, Badge, Button, H1, Lead, OutLink, Quiet, TextLink } from '../ui/bits';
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

const Blinker = ({ card, onBlink }: { card: Card; onBlink: (id: string) => void }) => (
  <Actions close>
    <Button small onClick={() => onBlink(card.id)}>
      Make it blink
    </Button>
  </Actions>
);

const CardPicture = ({ card, kind, onBlink }: { card: Card; kind: string; onBlink?: (id: string) => void }) => (
  <Tile
    under={card.plugged && onBlink && <Blinker card={card} onBlink={onBlink} />}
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
  const engine = useEngine();
  const { cards, owners, blink, noBlink } = useView();
  // What a step asked for is not for this page.
  const mine = blink && blink.of !== 'pick' ? blink : undefined;
  const found = cards.find((c) => c.id === mine?.found);
  // The blink that this page asked for ends when the person leaves the page.
  const asked = useRef(false);
  useEffect(
    () => () => {
      if (asked.current) void engine.act({ do: 'blink-stop' });
    },
    [engine],
  );
  useNoTouchTyping(!!mine?.on);
  // While the program says that no card can blink, no button stands there.
  const onBlink = noBlink
    ? undefined
    : (card: string) => {
        asked.current = true;
        void engine.act({ do: 'blink-card', card });
      };
  const plugged = cards.some((c) => c.plugged);
  return (
    <section>
      <H1>Your cards.</H1>
      <Lead>
        {`A card is not a key: one card can hold several keys${owners.length > 1 ? ', of more than one owner' : ''}. What you can lose is a card, so “lost or stolen” starts here, once for the card.`}
      </Lead>
      {plugged && noBlink && <Quiet>Cards can blink here when no plan is running.</Quiet>}
      {plugged && !noBlink && (
        <Actions close>
          <Button
            small
            onClick={() => {
              asked.current = true;
              void engine.act({ do: 'blink-all' });
            }}
          >
            Which card is this?
          </Button>
        </Actions>
      )}
      {mine?.lines.map((line) => (
        <Quiet key={line} say>
          {line}
        </Quiet>
      ))}
      {found && (
        <Quiet>
          <TextLink to={found.name ? to.area('card', found.id) : to.area('on-card', found.id)}>
            {found.name ? `It is the card ${found.name}.` : 'It is the YubiKey without a name.'}
          </TextLink>
        </Quiet>
      )}
      {GROUPS.map(({ role, title, kind }) => {
        const group = cards.filter((c) => c.name && c.role === role);
        if (!group.length) return null;
        return (
          <section key={role}>
            <H2 className="mt-7.5 max-w-[860px] border-t border-line pt-3.5 text-body">{title}</H2>
            <Shelf className="mt-4.5 mb-8.5">
              {group.map((card) => (
                <CardPicture key={card.id} card={card} kind={kind} onBlink={onBlink} />
              ))}
            </Shelf>
          </section>
        );
      })}
      {cards
        .filter((c) => !c.name)
        .map((card) => (
          <div key={card.id} className="mb-2">
            <p>
              <TextLink to={to.area('on-card', card.id)}>See what is on the YubiKey without a name</TextLink>
            </p>
            {card.plugged && onBlink && <Blinker card={card} onBlink={onBlink} />}
          </div>
        ))}
      <Quiet>Plug in a card that is not here, and ritueel shows it.</Quiet>
      <Quiet>
        ritueel does not see a card of another maker than YubiKey. The link to ask for yours opens in your normal browser, and ritueel itself sends nothing: <OutLink to={{ page: 'another-card' }} />
      </Quiet>
      <Foot />
    </section>
  );
}
