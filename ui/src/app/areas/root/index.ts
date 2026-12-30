// Area "root": the certificate root on two cards, in the cloud and in a locked file, the root certificate file, and the page
// of a root that is made. Its steps: engine/root.ts. Its part of the made-up engine: try/parts/root.ts.
// Not built yet: signing an intermediate from a request file. Its address is here already, and its page says so.
import { area } from '../area';
import { Account } from './Account';
import { Away } from './Away';
import { Certificate } from './Certificate';
import { Choices } from './Choices';
import { MakeKey } from './MakeKey';
import { Name } from './Name';
import { RUNS } from './runs';
import { Sheet } from './Sheet';
import { Sign } from './Sign';
import './root.css';

export const root = area({
  steps: { 'root-name': Name, 'root-account': Account, 'root-make': MakeKey, 'root-certificate': Certificate, 'root-away': Away },
  runs: RUNS,
  pages: { root: Sheet, sign: Sign },
  choices: { root: Choices },
});
