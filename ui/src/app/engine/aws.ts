// The steps that every goal with a key in AWS KMS shares: the account and the roles, the sign-in, and a ceremony that works
// in the service. ritueel asks for no secret of AWS: the person signs in with the tools of AWS and names the profile.
import type { StepBase } from './types';

/** The roles that a step can need a session of, as the act "aws-profiles" names them. */
export type AwsRole = 'admin' | 'ceremony';

export type AwsRun = 'cloud-root' | 'cloud-renew' | 'cloud-sign';

export type AwsStep = StepBase &
  (
    | { kind: 'aws-settings' }
    | { kind: 'aws-sign-in'; account: string; region: string; replicaRegion: string; roles: { key: AwsRole; name: string; arn: string; does: string }[] }
    | { kind: 'aws-run'; run: AwsRun; account: string; region: string; replicaRegion: string; facts: { name: string; text: string }[]; sure: string[] }
  );

/** The sessions that ritueel found for the profiles that the person named. */
export interface AwsNow {
  profiles: Partial<Record<AwsRole, string>>;
  sessions: { key: AwsRole; profile: string; who: string }[];
  problem?: string;
}

export interface AwsSettings {
  account: string;
  region: string;
  replicaRegion: string;
  adminRole: string;
  ceremonyRole: string;
  breakGlassRole: string;
  deletionRole: string;
}

export type AwsAct =
  | ({ do: 'aws-settings' } & AwsSettings)
  | { do: 'aws-profiles'; admin: string; ceremony: string }
  /** The person looked at the account and the roles and goes on. */
  | { do: 'aws-yes' }
  /** The person names other profiles. */
  | { do: 'aws-other' };
