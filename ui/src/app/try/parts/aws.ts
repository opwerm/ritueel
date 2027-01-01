// The made-up engine of the area "aws": the steps that every goal with a key in AWS KMS shares. The account, the roles and
// the sessions are made up: "Try it" reaches no cloud service.
import type { AwsLeft, AwsRole } from '../../engine/aws';
import type { Thing } from '../../engine/types';
import { bindLines } from '../lines';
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

/**
 * The three steps that make a signing key in AWS KMS: where it shall be made, the sign-in with the admin role alone, and the
 * ceremony with the published root card. `name` is what the person types as the yes.
 */
export function signingKeySteps(part: number, root: string, thing: Thing, name: () => string): MadeStep[] {
  const signIn = awsSignInStep(part, ['admin']);
  if (signIn.step.kind === 'aws-sign-in') {
    signIn.step.replicaRegion = '';
    signIn.step.roles = signIn.step.roles.map((role) => ({ ...role, does: 'It makes the signing key and signs with it once. Then it signs no more.' }));
  }
  return [
    { step: { kind: 'aws-signing-settings', part, title: 'Say where your signing key lives', needs: 'an AWS account with three roles' } },
    signIn,
    {
      step: {
        kind: 'touch',
        part,
        title: 'Make the signing key in AWS KMS',
        needs: `${root} and the sign-in to AWS, 1 touch`,
        run: 'cloud-key',
        card: root,
        cards: [root],
        only: false,
        touches: 1,
        sure: [
          `AWS KMS makes one key in the Region ${REGION} of the account ${ACCOUNT}. It stays in that Region.`,
          `The admin role makes it and signs with it once. Then only the signing role signs with it: ${arn('signing')}.`,
          `The role ${arn('deletion')} may schedule its deletion.`,
          `Your published main key on ${root} signs for it, with one touch. That signature cannot be taken back.`,
          'The key is in an AWS account. Whoever controls that account can let another role sign with it.',
          'AWS asks about USD 1 a month for the key. That was read on 2026-12-30.',
          'ritueel waits until AWS refuses the admin role. That can take up to 5 minutes.',
          'This was never run against the real AWS KMS.',
        ],
      },
      lines: bindLines(root, [thing.name], 1),
      asks: () => ({ kind: 'yes', name: name() }),
    },
  ];
}

/** The line of "Left to do" with what the release workflow needs. */
export const workflowLeft = (name: string): AwsLeft => ({ kind: 'release-workflow', key: `arn:aws:kms:${REGION}:${ACCOUNT}:key/example-${name}`, region: REGION, role: arn('signing') });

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
    'aws-signing-settings': (m) => {
      if (m.current()?.step.kind === 'aws-signing-settings') m.next();
    },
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
