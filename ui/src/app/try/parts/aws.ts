// The made-up engine of the area "aws": the steps that every goal with a key in AWS KMS shares. The account, the roles and
// the sessions are made up: "Try it" reaches no cloud service.
import type { AwsRole } from '../../engine/aws';
import type { Machine, TryPart } from '../part';
import type { MadeStep, World } from '../world';

const ACCOUNT = '111122223333';
const REGION = 'eu-central-1';
const REPLICA = 'eu-west-1';

const ROLES: Record<AwsRole, { name: string; does: string }> = {
  admin: { name: 'admin role', does: 'It makes the keys and reads them. It never signs.' },
  ceremony: { name: 'ceremony role', does: 'It is the only one that may sign with a key.' },
};
const arn = (role: string) => `arn:aws:iam::${ACCOUNT}:role/ritueel-${role}`;

export const awsSettingsStep = (part: number): MadeStep => ({ step: { kind: 'aws-settings', part, title: 'Say the account and the roles', needs: 'an account and roles that are made before' } });

export const awsSignInStep = (part: number, roles: AwsRole[]): MadeStep => ({
  step: {
    kind: 'aws-sign-in',
    part,
    title: 'Sign in to AWS',
    needs: 'a terminal on this computer',
    account: ACCOUNT,
    region: REGION,
    replicaRegion: REPLICA,
    roles: roles.map((key) => ({ key, arn: arn(key), ...ROLES[key] })),
  },
});

export const awsRunStep = (part: number, title: string, run: 'cloud-root' | 'cloud-sign', sure: string[], done?: (world: World) => void): MadeStep => ({
  step: { kind: 'aws-run', part, title, needs: 'the sign-in to AWS', run, account: ACCOUNT, region: REGION, replicaRegion: REPLICA, facts: [], sure },
  done,
});

const signIn = (m: Machine, profiles: Partial<Record<AwsRole, string>>, found: boolean) => {
  const step = m.current()?.step;
  if (step?.kind !== 'aws-sign-in') return;
  const sessions = found ? step.roles.map(({ key }) => ({ key, profile: profiles[key] ?? '', who: `arn:aws:sts::${ACCOUNT}:assumed-role/ritueel-${key}/example` })) : [];
  m.show({ phase: 'form', cloud: { profiles, sessions } });
};

export const aws: TryPart = {
  enter: {
    'aws-sign-in': () => ({ phase: 'form', cloud: { profiles: {}, sessions: [] } }),
    'aws-run': ({ world }) => ({ phase: 'form', ask: { kind: 'yes', name: world.areas.root.name } }),
  },
  acts: {
    'aws-settings': (m) => {
      if (m.current()?.step.kind === 'aws-settings') m.next();
    },
    'aws-profiles': (m, { admin, ceremony }) => signIn(m, { admin, ceremony }, true),
    'aws-other': (m) => signIn(m, m.world.goal?.now.cloud?.profiles ?? {}, false),
    'aws-yes': (m) => {
      if (m.current()?.step.kind === 'aws-sign-in' && m.world.goal?.now.cloud?.sessions.length) m.next();
    },
  },
};
