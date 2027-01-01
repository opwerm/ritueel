// "Sign in to AWS". ritueel asks for no secret of AWS and keeps none: the person signs in with the tools of AWS in a
// terminal, names the profile of each role, and looks at the account and the role before anything is made.
import { useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import { Actions, Button, Field, H1, Lead, Note, Quiet } from '../../ui/bits';
import { Fact, Facts } from '../../ui/layout';
import { Mono } from '../../ui/T';
import type { StepProps } from '../area';

export function SignIn({ step, now }: StepProps<'aws-sign-in'>) {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const [empty, setEmpty] = useState<ReadonlySet<string>>(new Set());
  const found = now.cloud?.sessions ?? [];
  const named = now.cloud?.profiles ?? {};

  if (now.phase === 'work') return <H1>ritueel looks at your sign-in.</H1>;

  if (found.length) {
    return (
      <>
        <H1>Is this the right account?</H1>
        <Facts>
          <Fact name="Account">
            <Mono>{step.account}</Mono>
          </Fact>
          <Fact name={step.replicaRegion ? 'Regions' : 'Region'}>{step.replicaRegion ? `${step.region}, copy in ${step.replicaRegion}` : step.region}</Fact>
          {found.map((session) => (
            <Fact key={session.key} name={step.roles.find((r) => r.key === session.key)?.name ?? session.key}>
              <Mono>{session.who}</Mono>
              {`, profile ${session.profile}`}
            </Fact>
          ))}
        </Facts>
        <Lead>Nothing is made yet.</Lead>
        <Actions>
          <Button tone="main" onClick={() => void engine.act({ do: 'aws-yes' })}>
            Yes, go on
          </Button>
          <Button onClick={() => void engine.act({ do: 'aws-other' })}>Name other profiles</Button>
        </Actions>
      </>
    );
  }

  function answer() {
    // A field is found by its place in the list: a word of the program is in no attribute of the page.
    const field = (key: string) => form.current?.querySelector<HTMLInputElement>(`#aws-profile-${step.roles.findIndex((r) => r.key === key)}`);
    const value = (key: string) => field(key)?.value.trim() ?? '';
    const missing = step.roles.filter((r) => !value(r.key)).map((r) => r.key);
    setEmpty(new Set(missing));
    if (missing[0]) {
      field(missing[0])?.focus();
      return;
    }
    // A goal that asks for one role sends the other one empty.
    void engine.act({ do: 'aws-profiles', admin: value('admin'), ceremony: value('ceremony') });
  }

  return (
    <>
      <H1>Sign in to AWS.</H1>
      <Lead>{step.roles.length > 1 ? 'Sign in to each role below' : 'Sign in to the role below'} in a terminal of this computer. Then type the name of its profile here.</Lead>
      <Quiet>
        For example <Mono>aws sso login --profile NAME</Mono>. ritueel asks for no password and no key of AWS, and keeps none.
      </Quiet>
      {now.cloud?.problem && <Note kind="stop">{now.cloud.problem}</Note>}
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          answer();
        }}
      >
        {/* Two roles stand side by side where there is room, so that the button stays in sight. */}
        <div className="grid max-w-[904px] items-start gap-x-6 md:grid-cols-2">
          {step.roles.map((role, i) => (
            <Field
              key={role.key}
              id={`aws-profile-${i}`}
              label={`Profile for the ${role.name}`}
              hint={`${role.does} ${role.arn}`}
              defaultValue={named[role.key] ?? ''}
              error={empty.has(role.key) ? 'Type the name of the profile.' : undefined}
              mono
            />
          ))}
        </div>
        <Actions>
          <Button type="submit" tone="main">
            Look at my sign-in
          </Button>
        </Actions>
      </form>
    </>
  );
}
