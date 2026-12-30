// The made-up folders of "Try it", and what a choice in them does. No folder of the visitor is opened: every name here is
// made up. The program lists real folders (internal/places), with the same places, names and errors.
import type { ChooseEntry, ChooseKind, ChooseView, PlaceKind } from '../../engine/choose';
import type { TryPart, Machine } from '../part';
import type { World } from '../world';

interface Folder {
  folders?: Record<string, Folder>;
  files?: string[];
  closed?: boolean;
  notShown?: number;
  more?: boolean;
}

export const STICK = '/media/person/SAFE-1';
export const DOWNLOADS = '/home/person/Downloads';

const PLACES: { kind: PlaceKind; name: string; path: string; label: string; folder: Folder }[] = [
  {
    kind: 'stick',
    name: 'SAFE-1',
    path: STICK,
    label: 'USB stick SAFE-1',
    folder: { folders: { keys: {}, old: { files: ['old-key.asc'] } }, files: ['old-key.asc', 'person-2019.asc'] },
  },
  {
    kind: 'stick',
    name: 'SAFE-2',
    path: '/media/person/SAFE-2',
    label: 'USB stick SAFE-2',
    folder: {
      folders: {
        keys: {},
        'A folder with a very long name that somebody gave it, kept-since-2019-and-never-renamed-again-because-nobody-dared-to': {},
        'Ćirić 山田 <b>notes</b>': { files: ['readme.txt'] },
      },
      notShown: 2,
    },
  },
  { kind: 'disk', name: 'vault', path: '/media/person/vault', label: 'Network folder vault', folder: { folders: { keys: {} } } },
  { kind: 'desktop', name: 'Desktop', path: '/home/person/Desktop', label: 'Folder Desktop', folder: {} },
  {
    kind: 'documents',
    name: 'Documents',
    path: '/home/person/Documents',
    label: 'Folder Documents',
    folder: { folders: { keys: {}, private: { closed: true }, scans: { files: ['scan-1.pdf', 'scan-2.pdf'], more: true } } },
  },
  { kind: 'downloads', name: 'Downloads', path: DOWNLOADS, label: 'Folder Downloads', folder: { files: ['holiday.jpg'] } },
  {
    kind: 'home',
    name: 'person',
    path: '/home/person',
    label: '~',
    folder: { folders: { backup: { folders: { ritueel: { folders: { 'example-club': { files: ['ritueel.yaml'] } } } } } } },
  },
];

/** What a choice is, once it is made. */
export interface Chosen {
  /** The folder or the file as a screen shows it, such as "Folder Documents/keys". */
  label: string;
  /** The last name: the file. */
  name: string;
}

export interface Choosing {
  kind: ChooseKind;
  nth?: number;
  hint?: string;
  dropped?: string[];
  /** Made-up files that stand in Downloads for this choice, before the others. */
  files?: string[];
  folder?: { place: string; names: string[] };
  why?: ChooseView['why'];
  /** What the choice does. A word: it was not taken, and the person chooses again. */
  then: (machine: Machine, chosen: Chosen) => ChooseView['why'] | void;
}

const isFile = (kind: ChooseKind) => kind === 'old-key' || kind === 'request';

const placesOf = (world: World) => PLACES.filter((p) => !(world.stickOut && p.path === STICK));

/** The folder at these names, if it is there and each step of the way may be opened. */
function folderAt(world: World, place: string, names: string[]): Folder | 'gone' | 'closed' {
  let at = placesOf(world).find((p) => p.path === place)?.folder;
  for (const name of names) {
    at = at && Object.hasOwn(at.folders ?? {}, name) ? at.folders?.[name] : undefined;
    if (at?.closed) return 'closed';
  }
  return at ?? 'gone';
}

const filesOf = (choosing: Choosing, place: string, names: string[], folder: Folder) => [...(place === DOWNLOADS && !names.length ? (choosing.files ?? []) : []), ...(folder.files ?? [])];

/** What the View shows of a choice. */
export function chooseView(world: World): ChooseView | undefined {
  const { choosing } = world;
  if (!choosing) return undefined;
  const { kind, nth, hint, dropped, folder: at, why } = choosing;
  const found = at && folderAt(world, at.place, at.names);
  const entries = (folder: Folder): ChooseEntry[] => [
    ...Object.keys(folder.folders ?? {}).map((name) => ({ name, folder: true })),
    ...(at ? filesOf(choosing, at.place, at.names, folder) : []).map((name) => ({ name, folder: false })),
  ];
  return {
    kind,
    nth,
    hint,
    dropped,
    places: placesOf(world).map(({ kind: of, name, path }) => ({ kind: of, name, path })),
    folder: at && typeof found === 'object' ? { ...at, entries: entries(found), notShown: found.notShown ?? 0, more: !!found.more } : undefined,
    why: found === 'gone' ? 'gone' : why,
  };
}

export const choose: TryPart = {
  look: (world, view) => {
    const chooses = chooseView(world);
    return chooses ? { ...view, choose: chooses } : view;
  },
  acts: {
    'choose-places': (m) => {
      const { choosing } = m.world;
      if (!choosing) return;
      Object.assign(choosing, { folder: undefined, why: undefined });
      m.changed();
    },
    'choose-open': (m, { place, names }) => {
      const { choosing } = m.world;
      if (!choosing) return;
      const found = folderAt(m.world, place, names);
      if (typeof found === 'object') Object.assign(choosing, { folder: { place, names }, why: undefined });
      else Object.assign(choosing, { why: found, folder: found === 'gone' ? undefined : choosing.folder });
      m.changed();
    },
    'choose-back': (m) => {
      if (!m.world.choosing) return;
      m.world.choosing = undefined;
      m.changed();
    },
    'choose-use': (m, { place, names }) => {
      const { choosing } = m.world;
      const from = placesOf(m.world).find((p) => p.path === place);
      if (!choosing) return;
      const file = isFile(choosing.kind);
      const way = file ? names.slice(0, -1) : names;
      const name = names[names.length - 1] ?? from?.name ?? '';
      const found = folderAt(m.world, place, way);
      // A choice of something of the wrong kind is not taken, and the page stays as it is.
      if (!file && typeof found !== 'object') {
        const parent = folderAt(m.world, place, names.slice(0, -1));
        if (typeof parent === 'object' && filesOf(choosing, place, names.slice(0, -1), parent).includes(name)) return;
      }
      // Something that is not there any more is said.
      if (!from || typeof found !== 'object') {
        Object.assign(choosing, { why: 'gone', folder: undefined });
        return m.changed();
      }
      if (file && !(names.length && filesOf(choosing, place, way, found).includes(name))) return;
      m.world.choosing = undefined;
      const why = choosing.then(m, { label: [from.label, ...names].join('/'), name });
      if (why) m.world.choosing = { ...choosing, why };
      m.changed();
    },
  },
};
