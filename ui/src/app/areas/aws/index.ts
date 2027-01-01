// Area "aws": the steps that every goal with a key in AWS KMS shares. Their types: engine/aws.ts.
import { area } from '../area';
import { Run } from './Run';
import { Settings } from './Settings';
import { SignIn } from './SignIn';

export const aws = area({ steps: { 'aws-settings': Settings, 'aws-sign-in': SignIn, 'aws-run': Run } });
