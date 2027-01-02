// Several new cards are plugged in: the person picks the one of this step. Nothing is written to a card here. How a card is
// picked is one act, `pick`: the page only says which one.
import { useEffect, useState } from 'react';
import FormControlLabel from '@mui/material/FormControlLabel';
import Radio from '@mui/material/Radio';
import RadioGroup from '@mui/material/RadioGroup';
import { Art } from '../../draw/Art';
import { useEngine, useOutfit, useView } from '../../engine/context';
import type { Card, Now, PickCard } from '../../engine/types';
import { formWords, numberWords } from '../../lib/cardwords';
import { useNoTouchTyping } from '../../lib/noTouchTyping';
import { Actions, Button, H1, Lead, Note, Quiet } from '../../ui/bits';
import { RoundOff, RoundOn } from '../../ui/choose';
import { T } from '../../ui/T';

const COUNT = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight'];

const pickable = (p: PickCard) => !p.reading && !p.inUse && !p.why;

/** What is said about a box that cannot be picked, or that was just put back. */
function state(p: PickCard): string {
  if (p.reading) return p.why ? `Cannot be picked yet. ${p.why}` : 'Reading the card...';
  if (p.inUse) return `Cannot be picked: in use as ${p.inUse}.`;
  if (p.why) return `Cannot be picked. ${p.why}`;
  return p.back ? 'Just put back.' : '';
}

function edgeOf(item: PickCard, chosen: boolean): string {
  if (chosen) return 'border-[3px] border-ink bg-paper p-[10.5px]';
  if (item.back) return 'border-[3px] border-gold bg-paper p-[10.5px]';
  return pickable(item) ? 'border-[1.5px] border-line bg-paper p-3' : 'border-[1.5px] border-dashed border-line bg-sunk p-3';
}

function Tile({ item, card, chosen }: { item: PickCard; card: Card; chosen: boolean }) {
  const { Grip } = useOutfit();
  const id = `pick-${item.id}`;
  const art = <Art thing={card} port={{ plugged: true }} />;
  const off = !pickable(item);
  const lines = [card.look ?? '', card.note ?? '', formWords(card.form), card.firmware ? `Firmware ${card.firmware}` : '', numberWords(card.number)].filter(Boolean);
  const said = state(item);
  return (
    <div className={`rounded-lg ${edgeOf(item, chosen)}`}>
      <div className={`mb-2 max-w-[260px] ${off ? 'opacity-50' : ''}`}>
        {Grip ? (
          <Grip card={card} name={card.number ? `new card ${card.number}` : 'new card'}>
            {art}
          </Grip>
        ) : (
          <label htmlFor={id} className="block">
            {art}
          </label>
        )}
      </div>
      <FormControlLabel
        value={item.id}
        disabled={off}
        disableTypography
        className="m-0 flex items-start gap-2.5"
        control={<Radio id={id} icon={<RoundOff />} checkedIcon={<RoundOn />} className="mt-[2px]" />}
        label={
          <span className="text-small">
            {lines.map((line) => (
              <span key={line} className="block">
                <T>{line}</T>
              </span>
            ))}
            {said && (
              <span className="block font-semibold">
                <T>{said}</T>
              </span>
            )}
          </span>
        }
      />
    </div>
  );
}

export function ChooseCard({ name, now }: { name: string; now: Now }) {
  const engine = useEngine();
  const { cards, blink } = useView();
  const [wanted, setWanted] = useState('');
  const list = now.pick ?? [];
  // Several new cards blink, and the person touches the one of this step. While a card is still read none blinks: it is asked
  // over its smart card side. The program ends the blink when a card comes or leaves, and this page asks for it anew.
  const free = list.filter(pickable);
  // The key holds every card of the list, so that it changes also when a card that does not blink comes or leaves.
  const blinks = !list.some((p) => p.reading) && free.length > 1 ? list.map((p) => `${p.id}:${pickable(p)}`).join() : '';
  useEffect(() => {
    if (blinks) void engine.act({ do: 'blink-pick' });
  }, [engine, blinks]);
  useEffect(
    () => () => {
      void engine.act({ do: 'blink-stop' });
    },
    [engine],
  );
  useNoTouchTyping(!!blink?.on);
  // A card that was taken out, or that cannot be picked any more, is not picked.
  const chosen = list.find((p) => p.id === wanted && pickable(p));
  const card = cards.find((c) => c.id === chosen?.id);
  const number = card?.number;
  // The button says the card by how it looks; by its number too when another one looks the same.
  const said = card?.look || card?.note;
  const twice = !!said && list.some((p) => p.id !== chosen?.id && cards.some((c) => c.id === p.id && (c.look || c.note) === said));
  const which = said ? `${said}${twice && number ? ` …${number}` : ''}` : number ? `card …${number}` : 'this card';
  return (
    <>
      <H1>{`Which card becomes ${name}?`}</H1>
      <Lead>
        {list.length === 1
          ? 'One card is plugged in. Pick it, or plug in another one. Nothing is written yet.'
          : `${COUNT[list.length] ?? list.length} cards are plugged in. Pick one. Nothing is written yet.`}
      </Lead>
      {now.stop?.why === 'unplugged' ? <Note>The card of this step was taken out. Pick a card again.</Note> : now.gone && <Note>A card was taken out.</Note>}
      {blinks && blink?.lines.map((line) => <Quiet key={line}>{line}</Quiet>)}
      {blinks && blink && !blink.on && blink.lines.length > 0 && (
        <Actions close>
          <Button small onClick={() => void engine.act({ do: 'blink-pick' })}>
            Blink again
          </Button>
        </Actions>
      )}
      <RadioGroup
        aria-label={`The card for ${name}`}
        value={chosen?.id ?? ''}
        onChange={(_, id) => setWanted(id)}
        className="grid max-w-[900px] grid-cols-[repeat(auto-fill,minmax(230px,1fr))] gap-3.5"
      >
        {list.map((item) => {
          const card = cards.find((c) => c.id === item.id);
          return card && <Tile key={item.id} item={item} card={card} chosen={item.id === chosen?.id} />;
        })}
      </RadioGroup>
      {list.length > 1 && (
        <div className="mt-4">
          <Quiet>Two look the same? Take one out and put it back: its box is marked. The number is printed on the card.</Quiet>
        </div>
      )}
      <Actions>
        <Button tone="main" disabled={!chosen} onClick={() => chosen && void engine.act({ do: 'pick', card: chosen.id })}>
          {`Use ${which} for ${name}`}
        </Button>
        {chosen && said && <Button onClick={() => void engine.act({ do: 'pick', card: chosen.id, change: true })}>Change how it looks</Button>}
      </Actions>
    </>
  );
}
