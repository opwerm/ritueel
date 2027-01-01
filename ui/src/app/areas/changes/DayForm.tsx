// "On which day should your old main key end?" ritueel proposes no day: only the person knows who still has the old key.
import { useEffect, useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import type { Day, KeyFacts } from '../../engine/changes';
import { swapTo, to } from '../../lib/route';
import { list } from '../../lib/words';
import { Actions, Button, GoTo, H1, Hint, Lead } from '../../ui/bits';
import { T } from '../../ui/T';
import { readDay, type DayProblem, type TypedDay } from './day';
import { DayFields } from './DayFields';
import { oldOf } from './words';

export function DayForm({ facts, today, todayText }: { facts: KeyFacts; today: Day; todayText: string }) {
  const engine = useEngine();
  const form = useRef<HTMLFormElement>(null);
  const chosen = facts.end?.day;
  const [typed, setTyped] = useState<TypedDay>({ day: String(chosen?.day ?? ''), month: String(chosen?.month ?? ''), year: String(chosen?.year ?? '') });
  const [problem, setProblem] = useState<DayProblem>();
  const { word, until } = oldOf(facts);
  const brought = facts.kind === 'brought';

  useEffect(() => {
    if (problem) form.current?.querySelector<HTMLElement>(`#end-${problem.field}`)?.focus();
  }, [problem]);

  function save() {
    const read = readDay(typed, today);
    if ('field' in read) return setProblem(read);
    void engine.act({ do: 'end-day', key: facts.id, day: read });
    swapTo(to.keys);
  }

  return (
    <section>
      <H1>{`On which day should your old ${word} end?`}</H1>
      <Lead>
        {`${facts.way === 'root' ? `Every machine that trusts your old ${word} needs your new root certificate first.` : `Everybody who trusts your old ${word} needs time to learn the new one.`} Only you know how long that takes, so ritueel proposes no day. Until that day ${until}.`}
      </Lead>
      <form
        ref={form}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        <fieldset className="mb-4.5 min-w-0">
          <legend className="mb-1 font-semibold">
            <T>{`Day to end ${brought ? 'your old GPG key' : word === 'root keys' ? list(facts.names) : facts.names[0]}`}</T>
          </legend>
          <DayFields typed={typed} onType={setTyped} today={today} problem={problem} />
          <Hint>{`Today is ${todayText}. If you are not sure, choose a later day. You can change it.`}</Hint>
        </fieldset>
        <Actions>
          <Button tone="main" type="submit">
            Save the day
          </Button>
          <GoTo to={to.keys}>Not now</GoTo>
        </Actions>
      </form>
    </section>
  );
}
