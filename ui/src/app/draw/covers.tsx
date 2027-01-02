// The covers of security keys, as our own simple drawings, and the keys that wear them. A key lies down: the hole is at the
// right end, the lower edge of the cover is at the left, by the plug. Nothing is random, so a key always looks the same. There
// is no logo and no picture of a maker here. The program knows the same names (internal/app/looks.go).
import { useId, type ReactNode } from 'react';
import type { Shape } from '../engine/types';

/** Draws a cover of w by h. `hole` says where the hole of the key is, as a part of w. */
export type Look = (w: number, h: number, hole?: number) => ReactNode;

const TAU = Math.PI * 2;
const n = (v: number) => Math.round(v * 10) / 10;
const pick = <V,>(list: V[], i: number): V => list[i % list.length] as V;
const ground = (w: number, h: number, fill: string) => <rect width={w} height={h} fill={fill} />;
const plain =
  (fill: string): Look =>
  (w, h) =>
    ground(w, h, fill);
/** The black lower end that some covers have. */
const foot = (w: number, h: number) => <rect width={n(w * 0.22)} height={h} fill="#131112" />;
/** A drawing that is made for 243 by 94, stretched to the cover. */
const fit = (w: number, h: number, children: ReactNode) => <g transform={`scale(${w / 243} ${h / 94})`}>{children}</g>;

/** A closed uneven line around a point. `turn` lets the radius grow on the way round, which makes a spiral. */
function wave(cx: number, cy: number, r: number, rough: number, seed: number, sy = 1, turn = 0, bend = 0) {
  const points = Array.from({ length: 97 }, (_, i) => {
    const a = (i / 96) * TAU;
    const d = r + (turn * i) / 96 + rough * (Math.sin(a * 11 + seed) + 0.6 * Math.sin(a * 23 + seed * 3)) + bend * Math.sin(a * 3 + seed / 4);
    return `${n(cx + d * Math.cos(a))} ${n(cy + d * sy * Math.sin(a))}`;
  });
  return `M${points.join('L')}Z`;
}

/** Rings of dots around the hole. A dot is small by the hole and grows with its distance. */
function rings(w: number, h: number, hole: number, grow: number, colour: (ring: number) => string) {
  const cx = w * hole;
  const cy = h / 2;
  const dots: ReactNode[] = [];
  for (let i = 0, d = w * 0.09; d < w * 1.1; i++, d *= grow) {
    for (let k = 0; k < 22; k++) {
      const a = ((k + (i % 2) / 2) / 22) * TAU;
      const [x, y, r] = [cx + d * Math.cos(a), cy + d * Math.sin(a), d * 0.095];
      if (x > -r && x < w + r && y > -r && y < h + r) dots.push(<circle key={`${i}.${k}`} cx={n(x)} cy={n(y)} r={n(r)} fill={colour(i)} />);
    }
  }
  return dots;
}
const dotted =
  (grow: number, colour: (ring: number) => string): Look =>
  (w, h, hole = 0.905) => (
    <>
      {ground(w, h, '#241f21')}
      {rings(w, h, hole, grow, colour)}
    </>
  );
const polka = (dot: string) => dotted(1.21, () => dot);
/* From the hole outwards. */
const RAINBOW = ['#f3c61c', '#ef7d1a', '#d5252c', '#8b2f8f', '#6fb2e0', '#93c83e'];
const doubleRainbow = dotted(1.28, (i) => pick(RAINBOW, i));

/* From the centre outwards. */
const DYE = ['#f6f3c8', '#d7263d', '#ee5a24', '#f7941d', '#f8d32a', '#9acb34', '#2ba84a', '#17a2b8', '#1173c4', '#2438a8', '#5b1a86'];
/** A spiral of dyed cloth: uneven bands, and pale folds that turn with them. */
const tieDye: Look = (w, h) => {
  const [cx, cy, step] = [w * 0.73, h * 0.5, w * 0.066];
  const at = (a: number, d: number) => `${n(cx + d * Math.cos(a))} ${n(cy + d * Math.sin(a))}`;
  return (
    <>
      {ground(w, h, '#36105a')}
      {Array.from({ length: DYE.length }, (_, i) => DYE.length - 1 - i).map((k) => (
        <path key={k} d={wave(cx, cy, step * k + step * 0.3, w * 0.008, k * 2, 1, step)} fill={pick(DYE, k)} stroke={pick(DYE, k)} strokeOpacity="0.45" strokeWidth={n(h / 20)} />
      ))}
      {Array.from({ length: 18 }, (_, i) => {
        const a = (i / 18) * TAU;
        const d = `M${at(a, 0)}Q${at(a + 0.2, w * 0.3)} ${at(a + 1.1, w * 0.8)}L${at(a + 1.18, w * 0.8)}Q${at(a + 0.34, w * 0.3)} ${at(a, 0)}Z`;
        return <path key={i} d={d} fill={i % 2 ? '#fff' : '#1c0a38'} opacity={i % 2 ? 0.3 : 0.16} />;
      })}
    </>
  );
};

/* Camouflage: [x, y, shade, turn], x and y as parts of the cover. */
const SPOTS: [number, number, number, number][] = [
  [0.03, 0.2, 0, 10], [0.1, 0.75, 1, 70], [0.17, 0.35, 2, 140], [0.23, 0.92, 0, 200], [0.28, 0.08, 1, 30], [0.34, 0.6, 0, 300],
  [0.4, 0.25, 2, 80], [0.45, 0.88, 1, 160], [0.52, 0.05, 0, 250], [0.57, 0.55, 1, 20], [0.62, 0.93, 2, 100], [0.66, 0.2, 2, 330],
  [0.72, 0.7, 0, 50], [0.78, 0.05, 1, 190], [0.83, 0.4, 0, 120], [0.87, 0.9, 1, 270], [0.94, 0.2, 2, 40], [0.98, 0.65, 0, 220],
  [0.3, 0.4, 1, 260], [0.36, 0.95, 2, 15], [0.5, 0.4, 0, 110], [0.8, 0.65, 2, 150], [0.93, 0.48, 1, 320], [0.6, 0.35, 2, 95],
];
const SPOT = 'M-13-3C-12-11-4-6 1-9S13-10 12-3 5 1 8 7-1 12-4 6-14 5-13-3Z';
const camo: Look = (w, h) => (
  <>
    {ground(w, h, '#f4f2ec')}
    {[0, 1].flatMap((layer) =>
      SPOTS.map(([x, y, c, turn], i) => (
        <path
          key={`${layer}.${i}`}
          d={SPOT}
          fill={pick(['#a9a9a6', '#6a6a68', '#101010'], c + layer)}
          transform={`translate(${n(((x + layer * 0.08) % 1) * w)} ${n(((y + layer * 0.45) % 1) * h)}) rotate(${turn + layer * 130}) scale(${n((h / 94) * (1 - layer * 0.3))})`}
        />
      )),
    )}
    {foot(w, h)}
  </>
);

/* Bands of stone around a teal core: [radius as a part of the width, colour]. */
const STONE: [number, string][] = [
  [0.95, '#1c5f8f'], [0.86, '#f2efe6'], [0.81, '#3f9cc4'], [0.74, '#9a5230'], [0.72, '#d9eff2'], [0.66, '#17456f'],
  [0.59, '#86c9da'], [0.54, '#9a5230'], [0.522, '#f2efe6'], [0.49, '#1b7f8a'], [0.41, '#176169'],
];
const geode: Look = (w, h) => (
  <>
    {ground(w, h, '#86c3dc')}
    {STONE.map(([r, c], i) => (
      <path key={r} d={wave(w * 0.36, h * 0.62, w * r, w * 0.006, i * 0.9, 0.47, 0, w * 0.035)} fill={c} />
    ))}
    <path d={wave(w * 0.33, h * 0.66, w * 0.25, w * 0.02, 2, 0.45)} fill="#2a8c8e" opacity="0.8" />
    <path d={wave(w * 0.38, h * 0.58, w * 0.12, w * 0.015, 5, 0.6)} fill="#0f474d" opacity="0.8" />
  </>
);

/* Triangles, from pink by the plug to blue by the hole. */
const PRISM = [
  ['#bd2575', '#d2418c', '#a3226f', '#c9649f'],
  ['#842a81', '#a8418f', '#702a82', '#9a4c9c'],
  ['#702a82', '#4a4a92', '#5f4f7e', '#3d64a0'],
];
const prism: Look = (w, h) => {
  const [side, high] = [w / 7, h / 4];
  return Array.from({ length: 4 * 16 }, (_, i) => {
    const [row, col] = [Math.floor(i / 16), i % 16];
    const x = ((col - 2 + (row % 2)) * side) / 2;
    const [base, tip] = (row + col) % 2 ? [row * high, (row + 1) * high] : [(row + 1) * high, row * high];
    const zone = pick(PRISM, Math.min(2, Math.floor((Math.max(0, x) / w) * 3)));
    return <path key={i} d={`M${n(x)} ${n(base)}h${n(side)}L${n(x + side / 2)} ${n(tip)}Z`} fill={pick(zone, row * 3 + col * 5)} />;
  });
};

/* The sun, in upright slices from pink (left) to orange: a fade without a gradient, so without an id. */
const SUN = ['#e8257c', '#ee3a74', '#f4506a', '#f86a58', '#fb8747', '#fea23c', '#ffb63a'];
function slice(i: number) {
  const [cx, r] = [184, 45];
  const [a, b] = [cx - r + (i * 2 * r) / SUN.length, cx - r + ((i + 1) * 2 * r) / SUN.length + 0.4];
  const up = (x: number) => n(Math.sqrt(Math.max(0, r * r - (Math.min(x, cx + r) - cx) ** 2)));
  return `M${n(a)} ${47 - up(a)}A${r} ${r} 0 0 1 ${n(b)} ${47 - up(b)}V${47 + up(b)}A${r} ${r} 0 0 1 ${n(a)} ${47 + up(a)}Z`;
}
const sunrise: Look = (w, h) =>
  fit(
    w,
    h,
    <>
      <rect width="243" height="94" fill="#a9195f" />
      <path fill="#d2206c" d="M60 0h80v94H60z" />
      <path fill="#6d1649" d="M200 0h43v94h-43z" />
      <path fill="#2c0f33" d="M224 0h19v94h-19z" />
      {SUN.map((c, i) => (
        <path key={c} d={slice(i)} fill={c} />
      ))}
      {[84, 98, 111, 123, 134, 144, 153, 161, 169, 177].map((x, i) => (
        <path key={x} d={`M${x} 0v94`} stroke="#461034" strokeWidth={n(5.5 - i * 0.45)} />
      ))}
      <path fill="#1c2466" d="M52 0l34 14-14 8 38 18-30 12 20 14-36 10 16 10-28 8z" />
      <path fill="#2b4fb0" d="M52 6l20 10-20 8zM52 40l30 8-30 12z" />
      <path fill="none" stroke="#35d0e0" strokeWidth="2.4" strokeLinejoin="round" d="M52 0l34 14-14 8 38 18-30 12 20 14-36 10 16 10-28 8M86 14L52 24M110 40L52 38M100 66L52 60" />
      <path fill="#35d0e0" d="M49 0h4v94h-4z" />
      <path fill="#ffb04a" d="M34 0h15v94H34z" />
      <path fill="#f4606a" d="M20 0h14v94H20z" />
      <path fill="#a3215f" d="M9 0h11v94H9z" />
      <path fill="#1d0c24" d="M0 0h9v94H0z" />
    </>,
  );

const infinite: Look = (w, h) => (
  <>
    {ground(w, h, '#74b93a')}
    {Array.from({ length: 32 }, (_, i) => {
      const [x, y] = [((i % 8) + (Math.floor(i / 8) % 2) / 2) * (w / 7.2), Math.floor(i / 8) * (h / 3.1)];
      return (
        <path key={i} d="M-13-7H6v3h8v8H6v3h-19zM-9 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0" fill="#a9d86f" fillRule="evenodd" transform={`translate(${n(x)} ${n(y)}) rotate(-35) scale(${n((h / 94) * 1.25)})`} />
      );
    })}
  </>
);

function flower(x: number, y: number, r: number, fill: string) {
  return (
    <g key={`${x}.${y}`} transform={`translate(${x} ${y})`}>
      {[0, 72, 144, 216, 288].map((a) => (
        <path key={a} d="M0 0C-7-4-7-11-2-11L0-8 2-11C7-11 7-4 0 0Z" fill={fill} transform={`rotate(${a}) scale(${r / 11})`} />
      ))}
      <circle r={r * 0.18} fill="#5b5675" />
    </g>
  );
}
/* [x, y, size, colour]: violet, light blue and a few dark ones, along the dark band. */
const BLOOMS: [number, number, number, number][] = [
  [16, 16, 15, 0], [40, 10, 10, 1], [30, 84, 16, 0], [60, 80, 11, 1], [76, 18, 13, 2], [104, 14, 11, 0], [128, 86, 14, 1],
  [150, 78, 12, 0], [166, 20, 16, 1], [190, 12, 11, 0], [214, 66, 16, 2], [232, 54, 11, 1], [200, 80, 13, 0], [96, 88, 9, 2],
];
const aloha: Look = (w, h) =>
  fit(
    w,
    h,
    <>
      <rect width="243" height="94" fill="#aebde2" />
      <path fill="#8bc67e" d="M0 0h96Q60 30 0 34zM243 94H130q40-34 113-36z" />
      <path fill="#bce6ee" d="M0 94V62q40 0 60 32zM243 0v36q-50-6-62-36z" />
      <path fill="none" stroke="#3f3d42" strokeWidth="15" d="M-8 66C40 60 50 14 110 6S170 14 188 0M70 100C110 60 160 88 190 66s34-30 62-28" />
      {BLOOMS.map(([x, y, r, c]) => flower(x, y, r, pick(['#9b8cc6', '#c3ecf3', '#3f3d42'], c)))}
    </>,
  );

/* Faces of our own, about 30 wide, around 0 0. The colours come from a list, one row for each animal. */
const dog = ([coat, patch, glass]: string[]) => (
  <>
    <path fill={patch} stroke="#241c18" strokeWidth="1.5" strokeLinejoin="round" d="M-13-4L-16-20Q-13-26-8-21L-2-12zM13-4L16-20Q13-26 8-21L2-12z" />
    <path fill="#eda9a4" d="M-12-10l-1-9 7 8zM12-10l1-9-7 8z" />
    <path fill={coat} stroke="#241c18" strokeWidth="1.5" d="M-14-2C-14-18 14-18 14-2Q16 15 0 15T-14-2Z" />
    <path fill={patch} d="M-12-6Q-6-14-1-8L-3 2-11 2z" />
    <ellipse cy="7" rx="8" ry="6" fill="#fbf6ee" />
    <path fill="#241c18" d="M-3.5 4h7L0 8zM-8.5-3a2.3 2.3 0 1 0 4.6 0 2.3 2.3 0 1 0-4.6 0M3.9-3a2.3 2.3 0 1 0 4.6 0 2.3 2.3 0 1 0-4.6 0" />
    <path fill="none" stroke="#241c18" strokeWidth="1.2" d="M0 7v3m-4 0q4 3 8 0" />
    <path fill="none" stroke={glass} strokeWidth="2.2" d="M-13-3a6.5 6.5 0 1 0 13 0 6.5 6.5 0 1 0-13 0M0-3a6.5 6.5 0 1 0 13 0A6.5 6.5 0 1 0 0-3" />
  </>
);
const cat = ([coat, mark]: string[]) => (
  <>
    <path fill={coat} stroke="#1b1716" strokeWidth="1.6" strokeLinejoin="round" d="M-16-3L-15-18-5-12Q0-14 5-12L15-18 16-3Q18 15 0 15T-16-3Z" />
    <path fill={mark} d="M-14-15l8 5-9 6zM14-15l-8 5 9 6z" />
    <path fill="none" stroke={coat === '#1b1716' ? '#fff' : '#1b1716'} strokeWidth="1.8" d="M-10-1q3-4 6 0M4-1q3-4 6 0M-4 7q2 2 4 0 2 2 4 0M-9 5l-11-1M9 5l11-1" />
    <path fill="#e8788a" d="M-2 3h4L0 6z" />
  </>
);
const PLACES: [number, number][] = [[66, 25], [52, 72], [103, 20], [106, 74], [142, 27], [158, 73], [190, 22], [210, 72], [232, 30]];
const faces =
  (face: (colours: string[]) => ReactNode, coats: string[][]): Look =>
  (w, h) => (
    <>
      {ground(w, h, '#ffffff')}
      {fit(
        w,
        h,
        PLACES.map(([x, y], i) => (
          <g key={i} transform={`translate(${x} ${y}) scale(1.1)`}>
            {face(pick(coats, i))}
          </g>
        )),
      )}
      {foot(w, h)}
    </>
  );

export const LOOKS: Record<string, Look> = {
  'Diamond Prism': prism,
  'Double Rainbow': doubleRainbow,
  Purple: plain('#b78eba'),
  'Urban Camo': camo,
  'Geode Blue': geode,
  Blue: plain('#83b9d9'),
  Red: plain('#c1222a'),
  Green: plain('#9aca3c'),
  'Polka Red': polka('#c1222a'),
  'Polka Blue': polka('#86b9d7'),
  'Polka Green': polka('#9bc940'),
  'Tie Dye': tieDye,
  YubiDogs: faces(dog, [['#d2a679', '#8a5a3a', '#d5252c'], ['#fbfbf8', '#fbfbf8', '#2196c9'], ['#fbfbf8', '#241c18', '#f0bd12'], ['#efe3d0', '#d9c3ae', '#e8739f']]),
  YubiCats: faces(cat, [['#1b1716', '#6a5a58'], ['#e8953c', '#b4621c'], ['#ffffff', '#f0a13e'], ['#b9b7b4', '#77746f']]),
  'Aloha Lavender': aloha,
  'Cyber Sunrise': sunrise,
  'Infinite Green': infinite,
};

/** The covers that are also sold for the small USB-C card without NFC. */
const SHORT = 11;

/** Which covers are sold for a shape: all of them when the shape is not known. */
export function looksFor(shape: Shape | undefined): string[] {
  if (shape === 'nano' || shape === 'bio') return [];
  const all = Object.keys(LOOKS);
  return shape === '5c' ? all.slice(0, SHORT) : all;
}

/** The cover of a name, and nothing for other words. */
export const lookOf = (name: string | undefined): Look | undefined => (name && Object.hasOwn(LOOKS, name) ? LOOKS[name] : undefined);

/** An outline of w by h from x, y: square corners at the left, a half circle at the right. */
const roundEnd = (x: number, y: number, w: number, h: number, c: number) =>
  `M${x + c} ${y}H${x + w - h / 2}a${h / 2} ${h / 2} 0 0 1 0 ${h}H${x + c}a${c} ${c} 0 0 1-${c}-${c}V${y + c}a${c} ${c} 0 0 1 ${c}-${c}Z`;

export interface CoverProps {
  look: Look;
  x?: number;
  y?: number;
  width: number;
  height: number;
  /** Where the hole is, as a part of the width. */
  hole?: number;
  /** A cover with a round end, as on the 5C. */
  round?: boolean;
}

/** A cover alone: a swatch, or the face of a key. */
export function Cover({ look, x = 0, y = 0, width, height, hole, round }: CoverProps) {
  const id = useId();
  return (
    <g transform={`translate(${x} ${y})`}>
      <clipPath id={id}>{round ? <path d={roundEnd(0, 0, width, height, 7)} /> : <rect width={width} height={height} rx={height * 0.09} />}</clipPath>
      <g clipPath={`url(#${id})`}>{look(width, height, hole)}</g>
    </g>
  );
}

const BODY = '#1b181a';
const GOLD = '#e2c36a';

/** A round thing in its black ring: the contact, or the hole. */
const ring = (cx: number, r: number, outer: number, fill: string, width = 2.5) => (
  <>
    <circle cx={cx} cy="60" r={outer} fill="#17141a" />
    <circle cx={cx} cy="60" r={r} fill={fill} stroke="#c9a23c" strokeWidth={width} />
  </>
);

function Plug({ kind }: { kind: 'c' | 'a' }) {
  if (kind === 'c')
    return (
      <>
        <rect x="8" y="37" width="46" height="46" rx="11" fill="#d8d6d2" stroke="#85817a" strokeWidth="1.5" />
        <path d="M12 45h38" stroke="#fff" strokeWidth="4" />
        <rect x="40" y="28" width="20" height="64" rx="5" fill={BODY} />
      </>
    );
  return (
    <>
      <rect x="4" y="26" width="56" height="68" rx="4" fill={BODY} />
      {[33, 48, 63, 78].map((y, i) => (
        <rect key={y} x={i === 0 || i === 3 ? 7 : 12} y={y} width={i === 0 || i === 3 ? 40 : 35} height="9" rx="1" fill={GOLD} />
      ))}
    </>
  );
}

/** The name of the card on a pale label. A long name is written smaller. */
function Sticker({ x, label }: { x: number; label: string }) {
  const size = Math.min(22, Math.max(8, Math.floor(84 / (label.length * 0.6))));
  return (
    <>
      <rect className="sticker" x={x} y="44" width="92" height="32" rx="4" />
      <text className="sticker-t" x={x + 46} y={60 + size * 0.34} textAnchor="middle" fontSize={size}>
        {label}
      </text>
    </>
  );
}

const noCover = (d: string) => <path d={d} fill="none" stroke="#8d867a" strokeDasharray="7 6" />;

export interface KeyProps {
  shape?: Shape;
  /** The plug of a full size or a Nano key. A 5C is always USB-C. */
  plug?: 'c' | 'a';
  look?: Look;
  label?: string;
  /** A root card has two stripes, as on every other drawing of a card. */
  root?: boolean;
  /** The card waits for a touch: its contacts are marked. */
  waits?: boolean;
}

const stripes = (x: number, y: number, h: number) => (
  <>
    <rect x={x} y={y} width="4" height={h} fill="#fff" opacity="0.8" />
    <rect x={x + 8} y={y} width="4" height={h} fill="#fff" opacity="0.8" />
  </>
);
const halo = (cx: number, cy: number, r: number) => <circle className="halo" cx={cx} cy={cy} r={r} />;

/** A key lying down, in a box of 320 by 120. Without a look it is black and dashed. A Bio is drawn as the full size key. */
export function Key({ shape, plug = 'c', look, label, root, waits }: KeyProps) {
  if (shape === 'nano')
    return (
      <>
        <g transform="translate(108 0)">
          <Plug kind={plug} />
        </g>
        <rect x="166" y="26" width="58" height="68" rx="10" fill={BODY} />
        {waits && halo(212, 60, 30)}
        <rect x="205" y="34" width="13" height="52" rx="5" fill={GOLD} stroke="#8f7430" strokeWidth="1.5" />
      </>
    );
  if (shape === '5c')
    return (
      <>
        <g transform="translate(58 0)">
          <Plug kind="c" />
        </g>
        {waits && halo(200, 15, 20)}
        {waits && halo(200, 105, 20)}
        {[10, 101].map((y) => (
          <rect key={y} x="186" y={y} width="28" height="9" rx="3.5" fill={GOLD} stroke="#8f7430" />
        ))}
        <path d={roundEnd(110, 15, 182, 90, 12)} fill={BODY} />
        {look ? <Cover look={look} x={115} y={20} width={172} height={80} hole={0.76} round /> : noCover(roundEnd(118, 23, 166, 74, 7))}
        {root && stripes(274, 36, 48)}
        {ring(246, 21, 28, '#f3eee2', 5.5)}
        {label && <Sticker x={121} label={label} />}
      </>
    );
  return (
    <>
      <Plug kind={plug} />
      <rect x="54" y="8" width="262" height="104" rx="15" fill={BODY} />
      {look ? <Cover look={look} x={60} y={13} width={251} height={94} /> : noCover('M70 16H300a8 8 0 0 1 8 8V96a8 8 0 0 1-8 8H70a8 8 0 0 1-8-8V24a8 8 0 0 1 8-8Z')}
      {root && stripes(240, 13, 94)}
      {waits && halo(196, 60, 36)}
      {ring(196, 23, 31, '#ecd278')}
      <circle cx="196" cy="60" r="15" fill="none" stroke="#b7943a" strokeWidth="1.5" />
      {ring(287, 9, 13, '#f3eee2')}
      {label && <Sticker x={68} label={label} />}
    </>
  );
}
