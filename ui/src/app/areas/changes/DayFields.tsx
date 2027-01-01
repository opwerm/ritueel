// The three parts of a day, as a person types them.
import type { Day } from '../../engine/changes';
import { ErrorLine, Input, Select } from '../../ui/bits';
import { MONTHS, type DayProblem, type TypedDay } from './day';

/** The three parts of the day are small labels under one legend. */
const Label = ({ field, children }: { field: keyof TypedDay; children: string }) => (
  <label className="mb-1 block text-small text-dim" htmlFor={`end-${field}`}>
    {children}
  </label>
);

interface DayFieldsProps {
  typed: TypedDay;
  onType: (typed: TypedDay) => void;
  today: Day;
  problem?: DayProblem;
}

export function DayFields({ typed, onType, today, problem }: DayFieldsProps) {
  const told = (field: keyof TypedDay) => (problem?.field === field ? { 'aria-invalid': true, 'aria-describedby': 'e-day' } : {});
  const choose = (field: 'month' | 'year', label: string, options: [value: number, text: string][]) => (
    <div>
      <Label field={field}>{label}</Label>
      <Select id={`end-${field}`} value={typed[field]} onChange={(e) => onType({ ...typed, [field]: e.target.value })} {...told(field)}>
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
    <>
      <div className="grid max-w-[440px] grid-cols-[70px_minmax(0,1fr)_minmax(0,1fr)] gap-x-3 sm:grid-cols-[90px_150px_130px]">
        <div>
          <Label field="day">Day</Label>
          <Input
            id="end-day"
            inputMode="numeric"
            maxLength={2}
            value={typed.day}
            onChange={(e) => onType({ ...typed, day: e.target.value })}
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
    </>
  );
}
