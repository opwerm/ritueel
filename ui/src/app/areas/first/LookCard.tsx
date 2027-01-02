// How does this card look? The person picks its cover or says it in their own words, so that they can tell it from the
// others. It is a help for the person and no proof: nothing decides by it.
import { useState } from 'react';
import FormControlLabel from '@mui/material/FormControlLabel';
import Radio from '@mui/material/Radio';
import RadioGroup from '@mui/material/RadioGroup';
import { Art } from '../../draw/Art';
import { Cover, lookOf, looksFor } from '../../draw/covers';
import { useEngine, useView } from '../../engine/context';
import type { Card, Now, Thing } from '../../engine/types';
import { formWords, numberWords } from '../../lib/cardwords';
import { Actions, Button, Field, H1, Lead, OutLink, Quiet } from '../../ui/bits';
import { RoundOff, RoundOn } from '../../ui/choose';
import { T } from '../../ui/T';

const MAX = 30;

/** What is wrong with words about a card. The program refuses the same (internal/owners). */
export function wrongWords(words: string): string | undefined {
  if ([...words].length > MAX) return `At most ${MAX} characters.`;
  if (/[\u115f\u1160\u2800\u3164\uffa0]/.test(words)) return 'Use only characters that can be seen.';
  if (/[0-9]{6}/.test(words)) return 'No six digits in a row: that could be a serial number.';
  return undefined;
}

function Swatch({ name }: { name: string }) {
  const look = lookOf(name);
  return (
    <svg viewBox="0 0 80 31" width="80" height="31" aria-hidden="true" focusable="false">
      {look && <Cover look={look} width={80} height={31} />}
    </svg>
  );
}

const Choice = ({ value, label, swatch }: { value: string; label: string; swatch?: boolean }) => (
  <FormControlLabel
    value={value}
    disableTypography
    className="m-0 flex items-center gap-2"
    control={<Radio icon={<RoundOff />} checkedIcon={<RoundOn />} />}
    label={
      <span className="flex items-center gap-2 text-small">
        {swatch && <Swatch name={value} />}
        <T>{label}</T>
      </span>
    }
  />
);

export function LookCard({ thing, now }: { thing: Thing; now: Now }) {
  const engine = useEngine();
  const { cards } = useView();
  const shown = now.fresh ?? '';
  const card: Card | undefined = cards.find((c) => c.id === shown);
  const [look, setLook] = useState(card?.look ?? '');
  const [note, setNote] = useState(card?.note ?? '');
  const [wrong, setWrong] = useState<string>();
  const looks = looksFor(card?.shape);
  const facts = [formWords(card?.form), card?.firmware ? `firmware ${card.firmware}` : '', numberWords(card?.number).toLowerCase()].filter(Boolean).join(', ');

  function save() {
    const words = note.trim().replace(/\s+/g, ' ');
    const problem = wrongWords(words);
    setWrong(problem);
    if (!problem) void engine.act({ do: 'look', card: shown, look, note: words });
  }

  return (
    <>
      <H1>How does this card look?</H1>
      <Lead>{`It becomes ${thing.name}. Say how it looks, and ritueel shows that beside its name, so that you can tell your cards apart. You can skip this.`}</Lead>
      <div className="max-w-[320px]">
        <Art thing={{ ...thing, look: look || undefined, shape: card?.shape, form: card?.form }} port={{ plugged: true }} />
      </div>
      {facts && <Quiet>{`The card: ${facts}.`}</Quiet>}
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        {looks.length > 0 && (
          <RadioGroup aria-label="The cover of the card" value={look} onChange={(_, name) => setLook(name)} className="mt-3 mb-4 grid max-w-[900px] grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-1.5">
            {looks.map((name) => (
              <Choice key={name} value={name} label={name} swatch />
            ))}
            <Choice value="" label="None of these" />
          </RadioGroup>
        )}
        <Field id="note" label="Your own words (you can leave this empty)" value={note} onChange={(e) => setNote(e.target.value)} error={wrong} />
        <Actions>
          <Button type="submit" tone="main">
            Save and choose the PIN
          </Button>
          <Button onClick={() => void engine.act({ do: 'look', card: shown, look: '', note: '' })}>Skip</Button>
          {now.chose && <Button onClick={() => void engine.act({ do: 'pick', card: '' })}>Back to the cards</Button>}
        </Actions>
      </form>
      <Quiet>
        The covers can be bought in the maker’s shop: <OutLink to={{ page: 'shop', kind: 'full' }} /> (full size with NFC) and <OutLink to={{ page: 'shop', kind: '5c' }} /> (YubiKey 5C). ritueel is not
        connected with the shop.
      </Quiet>
    </>
  );
}
