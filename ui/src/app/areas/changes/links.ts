// The addresses of this area, and the pages of the other areas that it leads to.
import type { KeyFacts } from '../../engine/changes';
import type { Way } from '../../engine/types';
import { to } from '../../lib/route';

/** The id of a key is its owner and its tile: "me/main". */
const cut = (id: string): [owner: string, tile: string] => {
  const at = id.indexOf('/');
  return [id.slice(0, at), id.slice(at + 1)];
};

export const link = {
  key: (id: string, ...page: string[]) => to.area('key', ...cut(id), ...page),
  /** The first page for a new key in one place. */
  place: (id: string, { place, account }: KeyFacts['places'][number]) => link.key(id, 'new', place, ...(account ? [account] : [])),
  card: (id: string, ...page: string[]) => to.area('card', id, ...page),
  add: (owner: string, way: Way, ...page: string[]) => to.area('add', owner, way, ...page),
  files: to.area('files'),
  open: to.area('open'),
  folderOff: to.area('folder-off'),
  practise: (way: Way) => to.area('practise', way),
  /** The root signs an intermediate, or again for a service that has a certificate. `id` is a key of the owner of the root. */
  sign: (id: string, service?: string) => to.area('sign', cut(id)[0], 'root', ...(service === undefined ? [] : [service])),
  /* pages of the other areas */
  /** The one Publish page: the public key, the list of key servers, and what was sent. `from`: where its "Back" goes. */
  publish: (id: string, ...from: 'files'[]) => to.area('publish', ...cut(id), ...from),
  signingKey: (owner: string, way: Way) => to.area('signing-key', owner, way),
};
