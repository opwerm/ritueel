// Area "publish": the Publish page ("publish/<owner>/<tile>"), the public key, where it is, GitHub by hand, the servers, a
// signing key for a person ("signing-key/<owner>/<way>"), and putting the cards away.
// Not built yet: its two addresses say so. Its steps: engine/publish.ts. Its part of the made-up engine: try/parts/publish.ts.
import { createElement } from 'react';
import { NotYet } from '../../screens/NotYet';
import { area } from '../area';

const Publish = () => createElement(NotYet, { title: 'Publish.' });
const SigningKey = () => createElement(NotYet, { title: 'Make a signing key.' });

export const publish = area({ pages: { publish: Publish, 'signing-key': SigningKey } });
