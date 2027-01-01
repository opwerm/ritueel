// The account, the Region and the three roles of the signing key of a software key in AWS KMS. ritueel writes them into the
// folder of the keys, and none of them is a secret.
import { useEffect, useRef, useState } from 'react';
import type { AwsSigningSettings } from '../../engine/aws';
import { useEngine } from '../../engine/context';
import { Actions, Button, Field, H1, Lead, Note, Quiet } from '../../ui/bits';
import type { StepProps } from '../area';

const FIELDS: { key: keyof AwsSigningSettings; label: string; hint: string }[] = [
  { key: 'account', label: 'Account', hint: '12 digits, made before.' },
  { key: 'region', label: 'Region', hint: 'Like eu-central-1.' },
  { key: 'adminRole', label: 'Admin role', hint: 'The ARN of the role that makes the key.' },
  { key: 'signingRole', label: 'Signing role', hint: 'The ARN of the role that your release workflow takes.' },
  { key: 'deletionRole', label: 'Deletion role', hint: 'The ARN of the role that may delete the key.' },
];

export function SigningSettings({ now }: StepProps<'aws-signing-settings'>) {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [empty, setEmpty] = useState<ReadonlySet<string>>(new Set());
  const typed = now.signing;

  // The program can answer with other settings than the person sent: those of an entry that was written by hand. The fields
  // show them then, and what a person types stays for as long as the program says nothing new.
  const settings = FIELDS.map((f) => typed?.[f.key] ?? '');
  useEffect(() => {
    FIELDS.forEach((f, i) => {
      const field = form.current?.querySelector<HTMLInputElement>(`#aws-${f.key}`);
      if (field) field.value = settings[i] ?? '';
    });
  }, settings);

  if (now.phase === 'missed') {
    return (
      <>
        <H1>A run stopped before.</H1>
        <Lead>ritueel closes the stopped run after your yes. Then it asks where your signing key lives.</Lead>
        <Actions close>
          <Button tone="main" onClick={() => void engine.act({ do: 'again' })}>
            Try again
          </Button>
        </Actions>
      </>
    );
  }

  function answer() {
    const value = (key: string) => form.current?.querySelector<HTMLInputElement>(`#aws-${key}`)?.value.trim() ?? '';
    const missing = FIELDS.filter((f) => !value(f.key)).map((f) => f.key);
    setEmpty(new Set(missing));
    if (missing.length) {
      form.current?.querySelector<HTMLInputElement>(`#aws-${missing[0]}`)?.focus();
      return;
    }
    const sent = Object.fromEntries(FIELDS.map((f) => [f.key, value(f.key)])) as unknown as AwsSigningSettings;
    void engine.act({ do: 'aws-signing-settings', ...sent });
  }

  return (
    <>
      <H1>Say where your signing key lives.</H1>
      <Quiet>Make the three roles in your account first. Each one has its own task.</Quiet>
      {typed?.problem && <Note kind="stop">{typed.problem}</Note>}
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer();
        }}
      >
        <div className="grid max-w-[904px] items-start gap-x-6 [--field-gap:6px] md:grid-cols-6">
          {FIELDS.map((f, i) => (
            <div key={f.key} className={`grid ${i < 2 ? 'md:col-span-3' : 'md:col-span-2'}`}>
              <Field id={`aws-${f.key}`} label={f.label} hint={f.hint} mono defaultValue={typed?.[f.key] ?? ''} error={empty.has(f.key) ? 'Type this.' : undefined} />
            </div>
          ))}
        </div>
        <Actions>
          <Button type="submit" tone="main">
            Continue
          </Button>
        </Actions>
      </form>
    </>
  );
}
