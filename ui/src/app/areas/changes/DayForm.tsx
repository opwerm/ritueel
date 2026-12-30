// "On which day should your old main key end?" ritueel proposes no day: only the person knows who still has the old key.
import { useEffect, useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import type { Day, KeyFacts } from '../../engine/changes';
import { swapTo, to } from '../../lib/route';
import { list } from '../../lib/words';
import { Actions, Button, ErrorLine, GoTo, H1, Input, Lead } from '../../ui/bits';
import { T } from '../../ui/T';
import { MONTHS, readDay, type DayProblem, type TypedDay } from './day';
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

  const told = (field: keyof TypedDay) => (problem?.field === field ? { 'aria-invalid': true, 'aria-describedby': 'e-day' } : {});
  const choose = (field: 'month' | 'year', label: string, options: [value: number, text: string][]) => (
    <div>
      <label htmlFor={`end-${field}`}>{label}</label>
      <select className="input" id={`end-${field}`} value={typed[field]} onChange={(e) => setTyped({ ...typed, [field]: e.target.value })} {...told(field)}>
        <option value="">choose</option>
        {options.map(([value, text]) => (
          <option key={value} value={value}>
            {text}
          </option>
        ))}
      </select>
    </div>
  );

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
        <fieldset>
          <legend>
            <T>{`Day to end ${brought ? 'your old GPG key' : word === 'root keys' ? list(facts.names) : facts.names[0]}`}</T>
          </legend>
          <div className="dayrow">
            <div>
              <label htmlFor="end-day">Day</label>
              <Input id="end-day" inputMode="numeric" maxLength={2} value={typed.day} onChange={(e) => setTyped({ ...typed, day: e.target.value })} {...told('day')} />
            </div>
            {choose(
              'month',
              'Month',
              MONTHS.map((month, i) => [i + 1, month]),
            )}
            {choose(
              'year',
              'Year',
              [0, 1, 2, 3].map((n) => [today.year + n, String(today.year + n)]),
            )}
          </div>
          {problem && <ErrorLine id="e-day">{problem.text}</ErrorLine>}
          <p className="hint">
            <T>{`Today is ${todayText}. If you are not sure, choose a later day. You can change it.`}</T>
          </p>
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
