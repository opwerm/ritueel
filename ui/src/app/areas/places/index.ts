// Area "places": keys in a cloud key service and in a locked file, signing keys, and the GPG key for software.
// Its steps: engine/places.ts. Its part of the made-up engine: try/parts/places.ts, and try/parts/soft.ts for the steps that
// the first own GPG key has too.
import { area } from '../area';
import { CloudAccount, SignAccount } from './Accounts';
import { SoftwareChoices } from './Choices';
import { Keyring } from './Keyring';
import { MakeKey } from './MakeKey';
import { Project } from './Project';
import { RUNS } from './runs';
import { UseKey } from './UseKey';

export const places = area({
  steps: { project: Project, 'cloud-account': CloudAccount, 'sign-account': SignAccount, 'make-key': MakeKey, 'use-key': UseKey, keyring: Keyring },
  runs: RUNS,
  choices: { software: SoftwareChoices },
});
