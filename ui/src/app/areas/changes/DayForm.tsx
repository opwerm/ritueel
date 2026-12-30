// "On which day should your old main key end?" ritueel proposes no day: only the person knows who still has the old key.
import { useEffect, useRef, useState } from 'react';
import { useEngine } from '../../engine/context';
import type { Day, KeyFacts } from '../../engine/changes';
import { swapTo, to } from '../../lib/route';
import { list } from '../../lib/words';
import { Actions, Button, ErrorLine, GoTo, H1, Hint, Input, Lead, Select } from '../../ui/bits';
import { T } from '../../ui/T';
import { MONTHS, readDay, type DayProblem, type TypedDay } from './day';
import { oldOf } from './words';

/** The three parts of the day are small labels under one legend. */
const Label = ({ field, children }: { field: keyof TypedDay; children: string }) => (
  <label className="mb-1 block text-small text-dim" htmlFor={`end-${field}`}>
    {children}
  </label>
);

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
      <Label field={field}>{label}</Label>
      <Select id={`end-${field}`} value={typed[field]} onChange={(e) => setTyped({ ...typed, [field]: e.target.value })} {...told(field)}>
        <option value="">choose</option>
        {options.map(([value, text]) => (
          <option key={value} value={value}>
            {text}
          </option>
        ))}
      </Select>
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
        <fieldset className="mb-4.5 min-w-0">
          <legend className="mb-1 font-semibold">
            <T>{`Day to end ${brought ? 'your old GPG key' : word === 'root keys' ? list(facts.names) : facts.names[0]}`}</T>
          </legend>
          <div className="grid max-w-[440px] grid-cols-[70px_minmax(0,1fr)_minmax(0,1fr)] gap-x-3 sm:grid-cols-[90px_150px_130px]">
            <div>
              <Label field="day">Day</Label>
              <Input
                id="end-day"
                inputMode="numeric"
                maxLength={2}
                value={typed.day}
                onChange={(e) => setTyped({ ...typed, day: e.target.value })}
                error={problem?.field === 'day' ? problem.text : undefined}
                {...told('day')}
              />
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
