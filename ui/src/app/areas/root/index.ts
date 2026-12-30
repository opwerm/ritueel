// Area "root": the certificate root on two cards, in the cloud and in a locked file, and the root certificate file. A root that
// is made has its sheet in the area "changes", like every key. Its steps: engine/root.ts. Its part of the made-up engine:
// try/parts/root.ts. Not built yet: signing an intermediate from a request file ("sign/<owner>/root").
import { createElement } from 'react';
import { NotYet } from '../../screens/NotYet';
import { area } from '../area';
import { Away } from './Away';
import { Certificate } from './Certificate';
import { Choices } from './Choices';
import { MakeKey } from './MakeKey';
import { Name } from './Name';
import { RUNS } from './runs';
import './root.css';

const Sign = () => createElement(NotYet, { title: 'Sign an intermediate.' });

export const root = area({
  steps: { 'root-name': Name, 'root-make': MakeKey, 'root-certificate': Certificate, 'root-away': Away },
  runs: RUNS,
  pages: { sign: Sign },
  choices: { root: Choices },
});
