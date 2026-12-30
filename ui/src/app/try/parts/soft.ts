// Keys that live in no card, for every goal of the made-up engine: the steps that make a main key in the cloud or in a locked
// file, the steps that make a signing key in each of the three places, and how such keys look on "Your keys". Everything here
// is made up, also the accounts.
import type { CloudAccount, KeyUse } from '../../engine/places';
import type { KeyTile, Place, Thing, Way } from '../../engine/types';
import type { ListStep } from '../../lists/catalogue';
import { colourOf, type MadeStep, type SignKey, type World } from '../world';

/** A main key in the cloud or in a locked file. */
export interface SoftMain {
  place: 'cloud' | 'file';
  name: string;
  /** The old GPG key becomes the main key in the file. */
  old?: boolean;
}

const KIND = { cards: 'card', cloud: 'cloud', file: 'file' } as const;
export const thingAt = (name: string, place: Place, role: Thing['role']): Thing => ({ name, kind: KIND[place], role, colour: colourOf(name) });

/* ---- the main key ---- */

const TWO_PLACES = 'two places for files, for example two USB sticks';

/** The steps of the lists that make a main key in the cloud or in a file. The part of the plan is always the second one. */
export function softMainSteps(from: ListStep, main: SoftMain): MadeStep[] {
  const thing = thingAt(main.name, main.place, 'root');
  const files: MadeStep = { step: { kind: 'files', part: 1, title: 'Save your main key in two places', needs: TWO_PLACES } };
  switch (from.kind) {
    case 'check-cloud-account':
      return [{ step: { kind: 'cloud-account', part: 1, title: 'Check your cloud account', needs: 'to be signed in to the account' } }];
    case 'make-cloud-key':
      return [{ step: { kind: 'make-key', part: 1, title: 'Make the main key', needs: 'nothing. The cloud service does it', which: 'main', thing } }];
    case 'make-file-key':
      return [{ step: { kind: 'make-key', part: 1, title: 'Make the main key', needs: 'nothing. ritueel does it', which: 'main', thing } }];
    case 'save-key-file':
      return [files];
    // An old key that becomes the main key: the lists have two steps for it that only the command line shows.
    case 'adopt-old-key':
      return main.place === 'file' ? [{ step: { kind: 'make-key', part: 1, title: 'Lock your main key', needs: 'nothing. ritueel does it', which: 'old', thing } }] : [];
    case 'keep-key-folder':
      return main.place === 'file' ? [files] : [];
    default:
      return [];
  }
}

/* ---- a signing key ---- */

export interface Signing {
  key: SignKey;
  /** The signing key has a cloud account of its own. */
  own: boolean;
  way: Way;
  /** The main key: the published root card, or a key that lives in no card. */
  main: string | SoftMain;
  part: number;
}

const SIGNER: Record<Way, string> = { gpg: 'ci-signer', software: 'release-signer', root: '' };

/** One step of the lists for a signing key. `nth` counts the new cards of the goal. */
export function signStep(kind: string, { key, own, way, main, part }: Signing, nth: () => number): MadeStep[] {
  const { name, place } = key;
  const thing = thingAt(name, place, 'sign');
  const soft = typeof main === 'string' ? undefined : main;
  const root = typeof main === 'string' ? main : '';
  const rootTouches = soft ? [] : [root, root];
  switch (kind) {
    case 'check-cloud-account':
      return [{ step: { kind: 'sign-account', part, title: `Check the account of ${name}`, needs: 'to be signed in to the account', key: name, own } }];
    case 'make-signing-key': {
      if (place !== 'cards') {
        const needs = place === 'cloud' ? 'nothing. The cloud service does it' : 'nothing. ritueel does it';
        return [{ step: { kind: 'make-key', part, title: `Make ${name}`, needs, which: 'sign', thing, signer: place === 'cloud' ? SIGNER[way] : undefined } }];
      }
      // On a card this is one step: the card makes its key, and the main key signs for it.
      const touches = [name, name, ...rootTouches];
      const cards = soft ? [name] : [name, root];
      return [
        { step: { kind: 'new-card', part, title: `Make ${name} ready`, needs: 'a new card and 1 touch', card: name, role: 'sign', colour: colourOf(name), nth: nth() } },
        {
          step: {
            kind: 'touch',
            part,
            title: `Make the signing key of ${name}`,
            needs: `${cards.join(' and ')}, ${touches.length} touches`,
            run: 'sign-key',
            card: name,
            cards,
            only: false,
            touches: touches.length,
            beside: soft && { thing: thingAt(soft.name, soft.place, 'root'), signs: true },
          },
          touches,
        },
      ];
    }
    case 'bind-signing-key': {
      if (place === 'cards') return [];
      const title = `The main key signs for ${name}`;
      if (soft) return [{ step: { kind: 'make-key', part, title, needs: 'nothing. ritueel does it', which: 'bind', thing: thingAt(soft.name, soft.place, 'root'), binds: name } }];
      return [
        {
          step: { kind: 'touch', part, title, needs: `${root} and its PIN, ${rootTouches.length} touches`, run: 'bind-key', card: name, cards: [root], only: false, touches: rootTouches.length, beside: { thing, signs: false } },
          touches: rootTouches,
        },
      ];
    }
    case 'use-signing-key':
      return [{ step: { kind: 'use-key', part: part + 1, title: `Use ${name} in your ${way === 'gpg' ? 'workflow' : 'release'}`, needs: 'nothing', key: thing, own } }];
    default:
      return [];
  }
}

/* ---- made-up accounts ---- */

const ROLES = { makes: 'ritueel-admin' };
const KEYS = { name: 'example-keys', number: '1111 0000 1111' };
const SERVICES = { name: 'example-services', number: '2222 0000 2222' };
const RELEASE = { name: 'example-release', number: '3333 0000 3333' };
const FLOW: Record<Way, string> = {
  gpg: 'example-person/example-notes, sign.yaml, on the main branch',
  software: 'example-org/example-tool, release.yaml, at a release tag',
  root: '',
};

/** The account of the main key. `other`: not the one that ritueel proposes, but the next one that this computer knows. */
export const mainAccount = (other: boolean): CloudAccount => ({
  ...(other ? SERVICES : KEYS),
  ...ROLES,
  service: 'AWS KMS, Ireland, with a copy in Frankfurt',
  signs: 'ritueel-ceremony',
  proposed: !other,
});

/** The account of a signing key. `other` is about the account of the main key, for a signing key in the same one. */
export const signAccount = (way: Way, own: boolean, mainInCloud: boolean, other: boolean): CloudAccount => ({
  ...(own ? RELEASE : other ? SERVICES : KEYS),
  ...ROLES,
  signs: SIGNER[way],
  only: FLOW[way],
  withMain: mainInCloud ? !own : undefined,
});

/** "Example Tool" is "example-tool" in the name of a file. */
export const slug = (name: string): string =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '') || 'my';

export function useOf(key: Thing, account: CloudAccount, owner: string): KeyUse {
  const publicKey = `${slug(owner)}-public-key.asc`;
  if (key.kind === 'cloud') return { at: `arn:aws:kms:eu-west-1:${account.number.replaceAll(' ', '')}:key/example-${key.name}`, publicKey };
  return key.kind === 'file' ? { at: `~/ritueel/${key.name}.key`, publicKey } : { publicKey };
}

/* ---- on "Your keys" ---- */

/** Where a main key lives, and until when it is valid. `out` are root cards that are not in their places, in words. */
export function mainTile(world: World, main: readonly string[], place: Place, until: string): KeyTile {
  const tile = { id: 'main', title: 'Main key', named: false, things: main.map((name) => thingAt(name, place, 'root')) };
  if (place !== 'cards') return { ...tile, text: `${place === 'cloud' ? 'In a cloud key service' : 'In a locked file on this computer'}. Valid until ${until}.` };
  const [published = '', standby = ''] = main;
  const out = world.cards.filter((c) => main.includes(c.name) && !c.placed).map((c) => c.name);
  const away = out.length ? ` ${out.join(' and ')} ${out.length > 1 ? 'are not yet in their places.' : 'is not yet in its place.'}` : '';
  const shared = world.areas.root.made?.names.includes(published) ? ' The same cards as for your certificate root.' : '';
  return { ...tile, text: `On two root cards: ${published} is published, ${standby} is the standby. Valid until ${until}.${shared}${away}` };
}

const LIVES: Record<Place, string> = { cards: 'on a card', cloud: 'in a cloud key service', file: 'in a locked file' };

export const signTile = ({ name, place }: SignKey, way: Way, until: string): KeyTile => ({
  id: name,
  title: name,
  named: true,
  text: `Signing key, ${LIVES[place]}. ${way === 'gpg' ? 'It signs only.' : place === 'cloud' ? 'It signs releases without a person.' : 'It signs releases.'} Valid until ${until}.`,
  things: [thingAt(name, place, 'sign')],
});
