// "on-card/<id>": what is on one card, and what can be done with it. ritueel reads the card when the page opens. No PIN and
// no yes is typed here: ritueel asks for both on a page of its own.
import { useEffect, useRef } from 'react';
import type { CardLine, CardPage } from '../../engine/cards';
import { useEngine, useView } from '../../engine/context';
import { to } from '../../lib/route';
import { useLabel } from '../../lib/useLabel';
import { Actions, Button, Field, H1, Note, Quiet } from '../../ui/bits';
import { Fact, Facts, H2, Kicker } from '../../ui/layout';
import { T } from '../../ui/T';
import { BackTo } from '../../screens/BackTo';

const BUSY: Record<NonNullable<CardPage['busy']>, string> = {
  reading: 'ritueel is reading the card. Leave it in.',
  working: 'ritueel is at work with the card. Leave it in.',
  emptying: 'ritueel is deleting. Do not take the card out and do not close ritueel. This cannot be stopped.',
};

const Said = ({ lines }: { lines: CardLine[] }) => (
  <ul className="mb-[1em] max-w-[70ch] list-disc pl-5">
    {lines.map((line, i) => (
      <li key={i} className={line.warn ? 'font-semibold text-crit' : ''}>
        {line.warn && 'Warning: '}
        <T>{line.text}</T>
      </li>
    ))}
  </ul>
);

export function OnCardPage({ rest }: { rest: string[] }) {
  const engine = useEngine();
  const view = useView();
  const label = useLabel();
  const [id = ''] = rest;
  const card = view.cards.find((c) => c.id === id);
  const page = view.cardPage?.id === id ? view.cardPage : undefined;
  const plugged = !!card?.plugged;

  // The card is read when there is no page of it yet, and again when it comes or leaves. The program loads its page anew
  // after each question, and what the last act said must stay there.
  const was = useRef(plugged);
  const there = !!card;
  const read = !!page;
  useEffect(() => {
    const moved = was.current !== plugged;
    was.current = plugged;
    if (there && (!read || moved)) void engine.act({ do: 'card-page', card: id });
  }, [engine, id, plugged, there, read]);

  const back = card?.name ? to.area('card', id) : to.cards;
  if (!card) {
    return (
      <section>
        <H1>This card is not here any more.</H1>
        <Actions>
          <BackTo to={to.cards} />
        </Actions>
      </section>
    );
  }
  const busy = !!page?.busy;
  return (
    <section>
      <Kicker>Your cards</Kicker>
      <H1>{card.name ? `The card ${label(card.name)}.` : 'A YubiKey without a name.'}</H1>
      {!page && <Quiet>ritueel has not read this card yet.</Quiet>}
      {page?.busy && <Quiet say>{BUSY[page.busy]}</Quiet>}
      {page?.waiting && <Note>{page.waiting}</Note>}
      {page?.markLost && <Note>{page.markLost}</Note>}
      {page?.said && (
        <Note kind={page.said.why.length || page.said.warn ? 'warn' : 'ok'}>
          {[page.said.words, ...page.said.why].map((line, i) => (
            <span key={i} className="block">
              <T>{line}</T>
            </span>
          ))}
        </Note>
      )}
      {page?.why.map((line) => (
        <Quiet key={line}>{line}</Quiet>
      ))}
      {page?.nameable && (
        <form
          className="mb-[1em]"
          onSubmit={(e) => {
            e.preventDefault();
            const name = e.currentTarget.querySelector<HTMLInputElement>('#card-name')?.value.trim() ?? '';
            void engine.act({ do: 'card-name', card: id, name });
          }}
        >
          <Field id="card-name" label="Give it a name" hint="Lower-case letters, digits and hyphens. ritueel keeps it in your own list." />
          <Actions close>
            <Button small type="submit" disabled={busy}>
              Give it this name
            </Button>
          </Actions>
        </form>
      )}
      {page && (
        <>
          {page.marked && <Quiet>Marked: never empty this card.</Quiet>}
          {page.markable && (
            <Actions close>
              <Button small disabled={busy} onClick={() => void engine.act({ do: page.marked ? 'card-unmark' : 'card-mark', card: id })}>
                {page.marked ? 'Take the mark away' : 'Never empty this card'}
              </Button>
            </Actions>
          )}
          {page.about.length > 0 && (
            <Facts>
              {page.about.map((row) => (
                <Fact key={row.name} name={row.name}>
                  <T>{row.text}</T>
                </Fact>
              ))}
            </Facts>
          )}
          {page.pins.length > 0 && <H2>PINs</H2>}
          {page.pins.map((row) => (
            <div key={row.pin} className="mb-3">
              <Quiet>
                <strong>
                  <T>{row.name}</T>.
                </strong> <T>{row.text}</T>
              </Quiet>
              {(row.test || row.change) && (
                <Actions close>
                  {row.test && (
                    <Button small disabled={busy} onClick={() => void engine.act({ do: 'card-pin', card: id, pin: row.pin, change: false })}>
                      {`Test the ${row.name}`}
                    </Button>
                  )}
                  {row.change && (
                    <Button small disabled={busy} onClick={() => void engine.act({ do: 'card-pin', card: id, pin: row.pin, change: true })}>
                      {`Change the ${row.name}`}
                    </Button>
                  )}
                </Actions>
              )}
            </div>
          ))}
          {page.parts.map((part) => (
            <div key={part.name} className="mt-5">
              <H2>{part.name}</H2>
              <Said lines={part.lines} />
              {part.summary && (
                <Quiet>
                  <T>{part.summary}</T>
                </Quiet>
              )}
              {part.why.map((line) => (
                <Quiet key={line}>{line}</Quiet>
              ))}
              {part.act && page.ask.length === 0 && (
                <Actions close>
                  <Button tone="danger" disabled={busy} onClick={() => void engine.act({ do: part.act === 'gpg-on' ? 'card-gpg-on' : 'card-empty', card: id })}>
                    {part.act === 'gpg-on' ? 'Switch the GPG part on again' : 'Empty the GPG part'}
                  </Button>
                </Actions>
              )}
            </div>
          ))}
          {page.ask.length > 0 && (
            <div className="mt-5">
              <H2>What happens when you say yes</H2>
              <Said lines={page.ask} />
              <Quiet>You say yes on the next page: you type the name of the card there. Before that, nothing changes.</Quiet>
              <Actions close>
                <Button tone="danger" disabled={busy} onClick={() => void engine.act({ do: 'card-empty-yes', card: id })}>
                  {page.askAct === 'gpg-on' ? 'Go on to switch it on' : 'Go on to the yes'}
                </Button>
              </Actions>
            </div>
          )}
        </>
      )}
      <Actions>
        <Button disabled={busy} onClick={() => void engine.act({ do: 'card-page', card: id })}>
          Look again
        </Button>
        <BackTo to={back} />
      </Actions>
    </section>
  );
}
