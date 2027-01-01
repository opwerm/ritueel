// The account, the two Regions and the four roles of a key in AWS KMS. ritueel writes them into the folder of the keys, and
// none of them is a secret.
import { useRef, useState } from 'react';
import type { AwsSettings } from '../../engine/aws';
import { useEngine } from '../../engine/context';
import { Actions, Button, Field, H1 } from '../../ui/bits';

const FIELDS: { key: keyof AwsSettings; label: string; hint: string }[] = [
  { key: 'account', label: 'Account', hint: '12 digits, made before.' },
  { key: 'region', label: 'Region', hint: 'Like eu-central-1.' },
  { key: 'replicaRegion', label: 'Region of the copy', hint: 'Like eu-west-1.' },
  { key: 'adminRole', label: 'Admin role', hint: 'The ARN of the role that makes the key.' },
  { key: 'ceremonyRole', label: 'Ceremony role', hint: 'The ARN of the role that signs.' },
  { key: 'breakGlassRole', label: 'Break-glass role', hint: 'The ARN of the role that may copy the key later.' },
  { key: 'deletionRole', label: 'Deletion role', hint: 'The ARN of the role that may delete the key.' },
];

export function Settings() {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [empty, setEmpty] = useState<ReadonlySet<string>>(new Set());

  function answer() {
    const value = (key: string) => form.current?.querySelector<HTMLInputElement>(`#aws-${key}`)?.value.trim() ?? '';
    const missing = FIELDS.filter((f) => !value(f.key)).map((f) => f.key);
    setEmpty(new Set(missing));
    if (missing.length) {
      form.current?.querySelector<HTMLInputElement>(`#aws-${missing[0]}`)?.focus();
      return;
    }
    const settings = Object.fromEntries(FIELDS.map((f) => [f.key, value(f.key)])) as unknown as AwsSettings;
    void engine.act({ do: 'aws-settings', ...settings });
  }

  return (
    <>
      <H1>Say the account and the roles.</H1>
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer();
        }}
      >
        {/* Three columns for the account and the Regions, two for the roles, so that the button stays in sight. */}
        <div className="grid max-w-[904px] items-start gap-x-6 [--field-gap:6px] md:grid-cols-6">
          {FIELDS.map((f, i) => (
            <div key={f.key} className={`grid ${i < 3 ? 'md:col-span-2' : 'md:col-span-3'}`}>
              <Field id={`aws-${f.key}`} label={f.label} hint={f.hint} mono error={empty.has(f.key) ? 'Type this.' : undefined} />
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
