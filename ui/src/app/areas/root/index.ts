// Area "root": the certificate root on two cards, in the cloud and in a locked file, the root certificate file, and signing an
// intermediate with the root. A root that is made has its sheet in the area "changes", like every key, and the plan before
// "Sign an intermediate" is a page of that area too. Its steps: engine/root.ts and engine/sign.ts. Its part of the made-up
// engine: try/parts/root.ts and try/parts/sign.ts.
import { area } from '../area';
import { Away } from './Away';
import { Certificate } from './Certificate';
import { Choices } from './Choices';
import { InstallLine } from './left';
import { MakeKey } from './MakeKey';
import { Name } from './Name';
import { RUNS } from './runs';
import { Answer, RootAccount, Unlock } from './SignAnswer';
import { Get, Install, Program } from './SignProgram';
import { Compare, Limits, Open } from './SignRequest';

export const root = area({
  steps: {
    'root-name': Name,
    'root-make': MakeKey,
    'root-certificate': Certificate,
    'root-away': Away,
    'sign-program': Program,
    'sign-get': Get,
    'sign-open': Open,
    'sign-limits': Limits,
    'sign-compare': Compare,
    'sign-cloud': RootAccount,
    'sign-unlock': Unlock,
    'sign-answer': Answer,
    'sign-install': Install,
  },
  runs: RUNS,
  left: { 'install-root': InstallLine },
  choices: { root: Choices },
});
