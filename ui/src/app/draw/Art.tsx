// The drawings: a card, a key in the cloud, a locked file, an old key, a file that is given out. A drawing is never the only
// sign: the name and the state stand beside it as text, so every drawing is hidden from a screen reader.
import type { ReactNode } from 'react';
import type { Card, Colour, Thing } from '../engine/types';
import { plainText } from '../ui/T';
import { Key, lookOf } from './covers';

const Done = () => (
  <g className="tick">
    <circle cx="300" cy="18" r="15" />
    <path d="M293 18l5 5 9-10" />
  </g>
);

/** The socket of the computer. */
const Port = () => (
  <>
    <rect className="port" x="0" y="26" width="40" height="68" rx="3" />
    <rect className="port-slot" x="31" y="38" width="9" height="44" />
  </>
);

function Svg({ look, wide, children }: { look: string; wide?: boolean; children: ReactNode }) {
  return (
    <svg className={`art ${look}`} viewBox={`0 0 ${wide ? 380 : 320} 120`} aria-hidden="true" focusable="false">
      {children}
    </svg>
  );
}

/** A name on the label of a drawing. A long name is written smaller, so that it stays on the label. */
function Label({ x, y, name, room = 98 }: { x: number; y: number; name: string; room?: number }) {
  const text = plainText(name, 60).slice(0, 20);
  const long = text.length > 6;
  const size = long ? Math.min(24, Math.max(8, Math.floor(room / (text.length * 0.6)))) : 24;
  return (
    <text className="sticker-t" x={x} y={long ? y - 8 + Math.round(size * 0.34) : y} textAnchor="middle" fontSize={size}>
      {text}
    </text>
  );
}

export interface ArtProps {
  /** A card can say how it looks, how it is shaped and which plug it has. */
  thing: Pick<Thing, 'name' | 'kind' | 'role' | 'colour' | 'lost' | 'unsigned'> & Partial<Pick<Card, 'look' | 'shape' | 'form'>>;
  /** Drawn at the side of the computer: plugged in, or a little away from it. */
  port?: { plugged: boolean };
  /** The card blinks and waits for a touch. */
  waits?: boolean;
  done?: boolean;
  /** ritueel works with this key now. */
  works?: boolean;
}

const cx = (...parts: (string | false | undefined)[]) => parts.filter(Boolean).join(' ');

export function Art({ thing, ...how }: ArtProps) {
  if (thing.kind === 'certificate') return <DocumentArt colour={thing.colour} done={how.done} />;
  if (thing.kind === 'old') return <OldArt thing={thing} done={how.done} />;
  if (thing.kind === 'cloud' || thing.kind === 'file') return <SoftArt thing={thing} done={how.done} works={how.works} />;
  if (thing.kind === 'document') return <DocumentArt colour={thing.colour} sealed={!thing.unsigned} done={how.done} />;
  return <CardArt thing={thing} {...how} />;
}

/** How far a small key is moved to the computer, which it would not reach from its place in the middle. */
const TO_PORT = { nano: -108, '5c': -58 };

function CardArt({ thing, port, waits, done }: ArtProps) {
  const known = thing.name !== '';
  const look = lookOf(thing.look);
  const { shape } = thing;
  // A card whose cover or shape is known wears its own drawing. Every other card is drawn in the colour of its role.
  if (look || shape === '5c' || shape === 'nano') {
    const label = plainText(thing.name, 60).slice(0, 20);
    return (
      <Svg wide={!!port} look={cx(waits && 'is-wait', thing.lost && 'is-lost')}>
        <g className={cx('key', port && !port.plugged && 'out')}>
          <g transform={port && (shape === 'nano' || shape === '5c') ? `translate(${TO_PORT[shape]} 0)` : undefined}>
            <Key shape={shape} plug={thing.form?.startsWith('a') ? 'a' : 'c'} look={look} label={label || undefined} root={thing.role === 'root'} waits={waits} />
          </g>
          {done && <Done />}
        </g>
        {port && <Port />}
      </Svg>
    );
  }
  return (
    <Svg wide={!!port} look={cx(known ? `c-${thing.colour ?? 'slate'}` : 'c-blank', waits && 'is-wait', thing.lost && 'is-lost')}>
      <g className={cx('key', port && !port.plugged && 'out')}>
        <rect className="plug" x="2" y="36" width="62" height="48" rx="3" />
        <rect className="plug-h" x="18" y="46" width="12" height="9" />
        <rect className="plug-h" x="18" y="65" width="12" height="9" />
        <rect className="body" x="56" y="8" width="258" height="104" rx="20" />
        {thing.role === 'root' && (
          <>
            <rect className="stripe" x="80" y="9" width="4" height="102" />
            <rect className="stripe" x="89" y="9" width="4" height="102" />
          </>
        )}
        {waits && <circle className="halo" cx="124" cy="60" r="36" />}
        <circle className="disc" cx="124" cy="60" r="27" />
        <circle className="disc-in" cx="124" cy="60" r="18" />
        <rect className="sticker" x="164" y="39" width="106" height="42" rx="3" />
        {known && <Label x={217} y={68} name={thing.name} />}
        <circle className="hole" cx="292" cy="60" r="10" />
        {done && <Done />}
      </g>
      {port && <Port />}
    </Svg>
  );
}

function SoftArt({ thing, done, works }: ArtProps) {
  return (
    <Svg look={cx(`c-${thing.colour ?? 'slate'}`, works && 'is-work')}>
      {thing.kind === 'cloud' ? (
        <path className="body" d="M74 110a40 40 0 0 1-6-79 62 62 0 0 1 108-14 48 48 0 0 1 66 16 39 39 0 0 1 8 77z" />
      ) : (
        <>
          <path className="body" d="M36 6h208l40 34v74H36z" />
          <path className="fold" d="M244 6v34h40z" />
        </>
      )}
      <path className="lock" d="M68 62v-9a12 12 0 0 1 24 0v9" />
      <rect className="lockb" x="60" y="60" width="40" height="30" rx="4" />
      <rect className="sticker" x="114" y="48" width="118" height="42" rx="3" />
      <Label x={173} y={77} name={thing.name} room={110} />
      {done && <Done />}
    </Svg>
  );
}

/** An old key that was brought along. It is drawn without a place, because ritueel does not know where it lives. */
function OldArt({ thing, done }: ArtProps) {
  return (
    <Svg look={`c-${thing.colour ?? 'slate'}`}>
      <path className="body" d="M100 48H300V72H286V92H270V72H258V86H244V72H100A40 40 0 1 1 100 48Z" />
      <circle className="hole" cx="46" cy="60" r="13" />
      <rect className="sticker" x="112" y="39" width="118" height="42" rx="3" />
      <Label x={171} y={68} name={thing.name} room={110} />
      {done && <Done />}
    </Svg>
  );
}

/** A file that is given out: a root certificate, or a request and its answer. A request has no seal yet. */
export function DocumentArt({ colour = 'slate', sealed = true, done }: { colour?: Colour; sealed?: boolean; done?: boolean }) {
  return (
    <Svg look={cx(`c-${colour}`, !sealed && 'no-seal')}>
      <path className="sheet" d="M70 4h150l34 30v82H70z" />
      <path className="sheet-f" d="M220 4v30h34z" />
      <path className="rule" d="M92 34h104M92 54h134M92 74h74" />
      <path className="seal-r" d="M196 96l-7 20 13-6 7 8 5-22zM228 96l7 20-13-6-7 8-5-22z" />
      <circle className="seal" cx="212" cy="86" r="17" />
      {done && <Done />}
    </Svg>
  );
}
