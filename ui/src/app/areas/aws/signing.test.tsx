import { describe, expect, it } from 'vitest';
import type { AwsLeft, AwsSigningSettings } from '../../engine/aws';
import type { Goal, Now, Step } from '../../engine/types';
import * as form from '../../program/form';
import { drawn, wordsOf } from '../../testkit';
import { KeyLeftLine } from './left';
import { SigningSettings } from './SigningSettings';

// The line of a left signing key, and the page of its settings. What they say must be true of that one key.

type KeyLeft = Extract<AwsLeft, { kind: 'signing-key-left' }>;
const EMPTY = { owners: [], cards: [], left: [] };
const ARN = 'arn:aws:kms:eu-central-1:111122223333:key/';
const ROLE = 'arn:aws:iam::111122223333:role/';
const left: KeyLeft = {
  kind: 'signing-key-left',
  account: '111122223333',
  region: 'eu-central-1',
  role: `${ROLE}deletion`,
  name: 'release-2026',
  created: '2026-12-30T10:00:00Z',
  not: `${ARN}good`,
  why: 'unused',
};
const named = (why: KeyLeft['why']): KeyLeft => ({ ...left, key: `${ARN}left`, created: undefined, not: undefined, why });
const line = (one: KeyLeft) => wordsOf(drawn(EMPTY, <KeyLeftLine left={one} />));

describe('the line of a signing key that is left', () => {
  it('with no name says how the key is known, which key it is not, and when nothing is left', () => {
    const words = line(left);
    for (const said of [
      'A run may have left a signing key in your AWS account.',
      'a signing key of ritueel: release-2026',
      'ritueel:openpgp-created',
      '2026-12-30T10:00:00Z',
      `It is not ${ARN}good, which a main key signed for.`,
      'When you find a key with both, ritueel does not use it, and it costs money until it is deleted.',
      'When no key has both, nothing is left.',
    ])
      expect(words).toContain(said);
    expect(words).not.toContain('cannot use');
    expect(line({ ...left, not: undefined })).not.toContain('It is not');
  });

  it('with a name says what goes on with the key, and deletes only one that is not wanted', () => {
    const wanted = 'When you do not want it, delete it.';
    expect(line(named('stands'))).toContain('“Add a signing key” on the page of your key goes on with it.');
    expect(line(named('apply'))).toContain('Another signing key signs already, so only ritueel apply goes on with this one.');
    expect(line(named('entry'))).toContain('The entry release-2026 of this key in ritueel.yaml is gone or was changed. Put it back as it was');
    for (const why of ['stands', 'apply', 'entry'] as const) expect(line(named(why)), why).toContain(wanted);
    expect(line(named('unused'))).toContain('ritueel does not use it.');
    for (const why of ['stands', 'apply', 'entry', 'unused'] as const) {
      expect(line(named(why)), why).toContain(`${ARN}left`);
      expect(line(named(why)), why).not.toMatch(/may have left|openpgp-created/);
    }
  });

  // The program sends these lines: TestTheLinesOfALeftKeyHaveTheFormOfThePage in internal/app looks for each of them here.
  const SENT = [
    '{"kind":"signing-key-left","why":"unused","region":"eu-central-1","role":"arn:aws:iam::111122223333:role/ritueel-deletion","account":"111122223333","name":"release-2026","created":"2026-12-30T10:00:00Z","not":"arn:aws:kms:eu-central-1:111122223333:key/good"}',
    '{"kind":"signing-key-left","key":"arn:aws:kms:eu-central-1:111122223333:key/left","why":"stands","region":"eu-central-1","role":"arn:aws:iam::111122223333:role/ritueel-deletion","account":"111122223333","name":"release-2026"}',
    '{"kind":"signing-key-left","key":"arn:aws:kms:eu-central-1:111122223333:key/left","why":"apply","region":"eu-central-1","role":"arn:aws:iam::111122223333:role/ritueel-deletion","account":"111122223333","name":"release-2026"}',
    '{"kind":"signing-key-left","key":"arn:aws:kms:eu-central-1:111122223333:key/left","why":"entry","region":"eu-central-1","role":"arn:aws:iam::111122223333:role/ritueel-deletion","account":"111122223333","name":"release-2026"}',
    '{"kind":"signing-key-left","key":"arn:aws:kms:eu-central-1:111122223333:key/left","why":"unused","region":"eu-central-1","role":"arn:aws:iam::111122223333:role/ritueel-deletion","account":"111122223333","name":"release-2026"}',
  ];

  it('has the form that the program sends', () => {
    for (const text of SENT) {
      const sent = JSON.parse(text) as KeyLeft;
      expect(form.view({ ...EMPTY, left: [sent] }), text).toBeUndefined();
      expect(line(sent), text).toContain('left a signing key in your AWS account.');
    }
    expect(form.view({ ...EMPTY, left: [{ ...left, why: 'other' }] })).toBeDefined();
  });
});

describe('the page of the settings of a signing key', () => {
  const step: Extract<Step, { kind: 'aws-signing-settings' }> = { kind: 'aws-signing-settings', part: 0, title: 'Say where your signing key lives', needs: '' };
  const goal = (now: Now): Goal => ({ title: 'Add a signing key', parts: ['Key'], steps: [step], at: 0, now, open: true }) as unknown as Goal;
  const page = (now: Now) => drawn(EMPTY, <SigningSettings step={step} goal={goal(now)} now={now} doneOf={() => ''} />);
  const settings: AwsSigningSettings = {
    account: '111122223333',
    region: 'eu-central-1',
    adminRole: `${ROLE}admin`,
    signingRole: `${ROLE}signing`,
    deletionRole: `${ROLE}deletion`,
  };

  it('has a way on when a stopped run is not closed yet, and no form that the program would not take', () => {
    const html = page({ phase: 'missed', stop: { why: 'stopped' } });
    expect(wordsOf(html)).toContain('Try again');
    expect(wordsOf(html)).toContain('closes the stopped run after your yes');
    expect(html).not.toContain('<input');
  });

  it('shows the settings that the program has', () => {
    const html = page({ phase: 'form', signing: settings });
    for (const value of Object.values(settings)) expect(html).toContain(`value="${value}"`);
  });
});
