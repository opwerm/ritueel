// The steps that every goal with a key in AWS KMS shares: the account and the roles, the sign-in, and a ceremony that works
// in the service. ritueel asks for no secret of AWS: the person signs in with the tools of AWS and names the profile.
import type { StepBase } from './types';

/** The roles that a step can need a session of, as the act "aws-profiles" names them. */
export type AwsRole = 'admin' | 'ceremony';

export type AwsRun = 'cloud-root' | 'cloud-renew' | 'cloud-sign';

/** The step with touches that makes a signing key in AWS KMS, and has the main key sign for it. */
export type AwsTouchRun = 'cloud-key';

export type AwsStep = StepBase &
  (
    | { kind: 'aws-settings' }
    /** Where the signing key of a software key is made: the account, the Region and three roles. */
    | { kind: 'aws-signing-settings' }
    | { kind: 'aws-sign-in'; account: string; region: string; replicaRegion: string; roles: { key: AwsRole; name: string; arn: string; does: string }[] }
    | { kind: 'aws-run'; run: AwsRun; account: string; region: string; replicaRegion: string; facts: { name: string; text: string }[]; sure: string[] }
  );

/**
 * The lines of "Left to do" of this area: what the release workflow needs (the ARN of the key, its Region and the signing
 * role), and a key that is left in AWS KMS and is not bound. There `role` is the one that deletes it, and `key` is missing
 * when the name of the key did not come back. Then `created` is the value of the tag that tells it from every other key, and
 * `not` names the good keys that it is not.
 */
export type AwsLeft =
  | { kind: 'release-workflow'; key: string; region: string; role: string }
  | { kind: 'signing-key-left'; key?: string; account: string; region: string; role: string; name: string; created?: string; not?: string; why: KeyLeftWhy };

/**
 * What can be done with a key that is left: the goal goes on with it ("stands"), or does so when its entry in ritueel.yaml
 * is put back ("entry"), only `ritueel apply` does ("apply"), or nothing does ("unused").
 */
export type KeyLeftWhy = 'stands' | 'entry' | 'apply' | 'unused';

/** The sessions that ritueel found for the profiles that the person named. */
export interface AwsNow {
  profiles: Partial<Record<AwsRole, string>>;
  sessions: { key: AwsRole; profile: string; who: string }[];
  problem?: string;
}

/** What the person typed before on the page of the signing key, and what is wrong with it. */
export interface AwsSigning extends AwsSigningSettings {
  problem?: string;
}

export interface AwsSigningSettings {
  account: string;
  region: string;
  adminRole: string;
  signingRole: string;
  deletionRole: string;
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
  | ({ do: 'aws-signing-settings' } & AwsSigningSettings)
  | { do: 'aws-profiles'; admin: string; ceremony: string }
  /** The person looked at the account and the roles and goes on. */
  | { do: 'aws-yes' }
  /** The person names other profiles. */
  | { do: 'aws-other' };
