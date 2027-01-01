// Area "aws": the steps that every goal with a key in AWS KMS shares. Their types: engine/aws.ts.
import { area } from '../area';
import { KeyLeftLine, WorkflowLine } from './left';
import { Run } from './Run';
import { RUNS } from './runs';
import { Settings } from './Settings';
import { SignIn } from './SignIn';
import { SigningSettings } from './SigningSettings';

export const aws = area({
  steps: { 'aws-settings': Settings, 'aws-signing-settings': SigningSettings, 'aws-sign-in': SignIn, 'aws-run': Run },
  runs: RUNS,
  left: { 'release-workflow': WorkflowLine, 'signing-key-left': KeyLeftLine },
});
